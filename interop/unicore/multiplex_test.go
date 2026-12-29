package unicore

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// counting tells how many connections have been opened.
type counting struct {
	uni.Direct
	n atomic.Int32
}

func (c *counting) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	c.n.Add(1)
	return c.Direct.DialTCP(ctx, to)
}

// crowd opens many pages at once, and says in how many connections they came.
func crowd(t *testing.T, e *e2eEnv, c thirdCase, pages int) int {
	t.Helper()
	via := &counting{}
	c.via = via
	set, id := thirdSet(t, c)
	defer set.Close()
	o, err := set.Outbound(id)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range pages {
		wg.Go(func() {
			if err := nativeGet(e, o, "127.0.0.1"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	return int(via.n.Load())
}

func TestMultiplex(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e")
	}
	e := newEnv(t)
	port := map[string]int{}
	var inbounds []any
	for _, padding := range []bool{false, true} {
		for typ, extra := range map[string]obj{
			"vless": {"users": []any{obj{"uuid": e2eUUID}}}, "vmess": {"users": []any{obj{"uuid": e2eUUID}}},
			"trojan": {"users": []any{obj{"password": e2ePass}}, "tls": e.serverTLS()}, "shadowsocks": {"method": "2022-blake3-aes-128-gcm", "password": e2eSS128},
		} {
			tag := typ
			if padding {
				tag += " padding"
			}
			port[tag] = freePort(t)
			in := obj{"type": typ, "tag": tag, "listen": "127.0.0.1", "listen_port": port[tag], "multiplex": obj{"enabled": true, "padding": padding}}
			for k, v := range extra {
				in[k] = v
			}
			inbounds = append(inbounds, in)
		}
	}
	startCore(t, obj{"log": obj{"level": "error"}, "inbounds": inbounds, "outbounds": []any{obj{"type": "direct", "tag": "direct"}}})
	user := map[string]obj{"vless": {"uuid": e2eUUID}, "vmess": {"uuid": e2eUUID}, "trojan": {"password": e2ePass, "tls": clientTLS()},
		"shadowsocks": {"method": "2022-blake3-aes-128-gcm", "password": e2eSS128}}
	client := func(typ, server string, mux obj) obj {
		o := obj{"type": typ, "tag": "x", "server": "127.0.0.1", "server_port": port[server], "multiplex": mux}
		for k, v := range user[typ] {
			o[k] = v
		}
		return o
	}
	for _, protocol := range []string{"h2mux", "smux", "yamux"} {
		for typ := range user {
			c := thirdCase{udp: true, half: protocol != "smux", from: client(typ, typ, obj{"enabled": true, "protocol": protocol})}
			t.Run(protocol+" "+typ, func(t *testing.T) { runThird(t, e, c) })
			if typ == "trojan" {
				t.Run("reconnect: "+protocol+" "+typ, func(t *testing.T) { reconnects(t, e, c) })
			}
			t.Run(protocol+" padding "+typ, func(t *testing.T) {
				runThird(t, e, thirdCase{udp: true, from: client(typ, typ+" padding", obj{"enabled": true, "protocol": protocol, "padding": true})})
			})
		}
		t.Run(protocol+" many", func(t *testing.T) {
			if n := crowd(t, e, thirdCase{from: client("vless", "vless", obj{"enabled": true, "protocol": protocol, "max_connections": 2, "min_streams": 4})}, 32); n > 2 {
				t.Errorf("%d connections instead of two", n)
			}
			if n := crowd(t, e, thirdCase{from: client("vless", "vless", obj{"enabled": true, "protocol": protocol, "max_streams": 8})}, 32); n < 4 || n > 6 {
				t.Errorf("%d connections, eight streams in each", n)
			}
		})
		t.Run(protocol+" of clash", func(t *testing.T) {
			proxy := obj{"name": "p", "type": "vless", "server": "127.0.0.1", "port": port["vless"], "uuid": e2eUUID, "udp": true, "smux": obj{"enabled": true, "protocol": protocol}}
			runThird(t, e, thirdCase{udp: true, from: obj{"type": "clash", "tag": "x", "proxy": proxy}})
			proxy["smux"] = obj{"enabled": true, "protocol": protocol, "only-tcp": true, "max-connections": 1}
			runThird(t, e, thirdCase{udp: true, from: obj{"type": "clash", "tag": "x", "proxy": proxy}})
		})
	}
	t.Run("a server that nobody is behind", func(t *testing.T) { // the refusal comes through the multiplexer
		set, id := thirdSet(t, thirdCase{from: client("vless", "vless", obj{"enabled": true})})
		defer set.Close()
		o, err := set.Outbound(id)
		if err != nil {
			t.Fatal(err)
		}
		c, err := o.DialTCP(context.Background(), uni.NewTarget("127.0.0.1", uint16(freePort(t))))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write([]byte("x"))
		time.AfterFunc(8*time.Second, func() { _ = c.Close() })
		if n, err := c.Read(make([]byte, 1)); err == nil {
			t.Errorf("%d bytes from nowhere", n)
		}
	})
}

// TestXraySubscriptions: what subscriptions for Xray are full of, against its own server.
func TestXraySubscriptions(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e")
	}
	e := newEnv(t)
	var inbounds []any
	server := func(protocol string, settings, stream obj) int {
		port := freePort(t)
		if settings == nil {
			settings = obj{"clients": []any{obj{"id": e2eUUID}}, "decryption": "none"}
		}
		inbounds = append(inbounds, obj{"listen": "127.0.0.1", "port": port, "protocol": protocol, "settings": settings, "streamSettings": stream})
		return port
	}
	client := func(tag string, port int, more, stream obj) obj {
		s := obj{"address": "127.0.0.1", "port": port, "id": e2eUUID, "encryption": "none"}
		for k, v := range more {
			s[k] = v
		}
		return obj{"tag": tag, "protocol": "vless", "settings": s, "streamSettings": stream}
	}
	x := func(more obj, outbounds ...any) obj {
		o := obj{"type": "xray", "tag": "x", "outbounds": outbounds}
		for k, v := range more {
			o[k] = v
		}
		return o
	}
	tlsServer := obj{"network": "raw", "security": "tls", "tlsSettings": obj{"certificates": []any{obj{"certificateFile": e.certPath, "keyFile": e.keyPath, "oneTimeLoading": true}}}}
	tlsClient := obj{"network": "raw", "security": "tls", "tlsSettings": obj{"serverName": "test.local", "allowInsecure": true, "fingerprint": "chrome"}}
	header := func(request obj, tls obj) obj {
		h := obj{"type": "http"}
		if request != nil {
			h["request"] = request
		}
		o := obj{"network": "tcp", "tcpSettings": obj{"header": h}}
		for k, v := range tls {
			if k != "network" {
				o[k] = v
			}
		}
		return o
	}

	plain, second := server("vless", nil, nil), server("vless", nil, nil)
	vision := server("vless", obj{"clients": []any{obj{"id": e2eUUID, "flow": "xtls-rprx-vision"}}, "decryption": "none"}, tlsServer)
	request := obj{"path": []string{"/a", "/b"}, "headers": obj{"Host": []string{"one.example", "two.example"}, "User-Agent": []string{"x"}}}
	web := server("vmess", obj{"clients": []any{obj{"id": e2eUUID}}}, header(request, nil))
	webDefault := server("vless", nil, header(nil, nil))
	webTLS := server("vless", nil, header(request, tlsServer))
	startXrayServer(t, obj{"log": obj{"loglevel": "error"}, "inbounds": inbounds,
		"outbounds": []any{obj{"protocol": "freedom", "settings": obj{"firewall": []any{obj{"action": "allow"}}}}}})
	dead := freePort(t)

	mux := func(more obj) obj { return obj{"multiplex": more} }
	vmess := obj{"tag": "a", "protocol": "vmess", "settings": obj{"vnext": []any{obj{"address": "127.0.0.1", "port": web, "users": []any{obj{"id": e2eUUID, "alterId": 0, "security": "auto"}}}}},
		"streamSettings": header(request, nil)}
	chained := client("a", plain, nil, obj{"network": "raw", "sockopt": obj{"dialerProxy": "b"}})
	direct := obj{"tag": "direct", "protocol": "freedom"}
	watch := obj{"subjectSelector": []string{"n-"}, "probeUrl": fmt.Sprintf("http://127.0.0.1:%d/small", e.httpPort), "probeInterval": "1s", "enableConcurrency": true}
	for _, c := range []thirdCase{
		{name: "mux", udp: true, again: true, from: x(nil, client("a", plain, mux(obj{"concurrency": 8}), nil))},
		{name: "mux with another connection for udp", udp: true, from: x(nil, client("a", plain, mux(obj{"concurrency": 8, "xudpConcurrency": 4}), nil))},
		{name: "mux only for udp", udp: true, from: x(nil, client("a", plain, mux(obj{"xudpConcurrency": 4}), nil))},
		{name: "mux vision", udp: true, inner: true, from: x(nil, client("a", vision, obj{"flow": "xtls-rprx-vision", "multiplex": obj{"concurrency": 8}}, tlsClient))},

		{name: "http header vmess", from: x(nil, vmess), again: true},
		{name: "http header of its own", udp: true, from: x(nil, client("a", webDefault, nil, header(nil, nil)))},
		{name: "http header tls", udp: true, from: x(nil, client("a", webTLS, nil, header(request, tlsClient)))},
		{name: "http header link", link: fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp&security=tls&sni=test.local&allowInsecure=1&headerType=http&host=one.example,two.example&path=/a,/b#x", e2eUUID, webTLS)},
		{name: "http header clash", from: obj{"type": "clash", "tag": "x", "proxy": obj{"name": "p", "type": "vmess", "server": "127.0.0.1", "port": web, "uuid": e2eUUID, "alterId": 0, "cipher": "auto",
			"network": "http", "http-opts": obj{"method": "GET", "path": []string{"/a", "/b"}, "headers": obj{"Host": []string{"one.example"}}}}}},
		{name: "http header with another path", bad: true, from: x(nil, client("a", webTLS, nil, header(obj{"path": []string{"/no"}}, tlsClient)))},

		{name: "chain", udp: true, from: x(nil, chained, client("b", second, nil, nil), direct)},
		{name: "chain through a direct outbound", udp: true, from: x(nil, client("a", plain, nil, obj{"sockopt": obj{"dialerProxy": "direct"}}), direct)},
		{name: "chain through a dead server", bad: true, from: x(nil, chained, client("b", dead, nil, nil))},
		{name: "random", udp: true, from: x(obj{"balancer": obj{"selector": []string{"n-"}}}, client("n-1", plain, nil, nil), client("n-2", second, nil, nil), client("other", dead, nil, nil))},
		{name: "round robin", udp: true, from: x(obj{"balancer": obj{"selector": []string{"n-"}, "strategy": obj{"type": "roundRobin"}}}, client("n-1", plain, nil, nil), client("n-2", second, nil, nil))},
		{name: "least ping before the first look", udp: true, from: x(obj{"observatory": watch, "balancer": obj{"selector": []string{"n-"}, "strategy": obj{"type": "leastPing"}, "fallbackTag": "n-1"}},
			client("n-1", plain, nil, nil), client("n-2", second, nil, nil))},
	} {
		t.Run(c.name, func(t *testing.T) { runThird(t, e, c) })
		if c.again {
			t.Run("reconnect: "+c.name, func(t *testing.T) { reconnects(t, e, c) })
		}
	}
	t.Run("mux many", func(t *testing.T) {
		if n := crowd(t, e, thirdCase{from: x(nil, client("a", plain, mux(obj{"concurrency": 8}), nil))}, 32); n < 4 || n > 6 {
			t.Errorf("%d connections, eight streams in each", n)
		}
	})
	t.Run("mux and QUIC", func(t *testing.T) {
		for rule, refused := range map[string]bool{"": true, "reject": true, "allow": false, "skip": false} {
			set, id := thirdSet(t, thirdCase{from: x(nil, client("a", plain, mux(obj{"concurrency": 8, "xudpProxyUDP443": rule}), nil))})
			o, err := set.Outbound(id)
			if err != nil {
				t.Fatal(err)
			}
			pc, err := o.ListenUDP(context.Background(), uni.NewTarget("127.0.0.1", 443))
			if (err != nil) != refused {
				t.Errorf("%q: %v", rule, err)
			}
			if err == nil {
				_ = pc.Close()
			}
			_ = set.Close()
		}
	})
	// The reserve is dead: only the measuring can find the server that works.
	burst := obj{"subjectSelector": []string{"n-"}, "pingConfig": obj{"destination": fmt.Sprintf("http://127.0.0.1:%d/small", e.httpPort), "interval": "10s", "timeout": "2s", "sampling": 2, "httpMethod": "GET"}}
	for name, o := range map[string]obj{
		"least ping": {"observatory": watch, "balancer": obj{"selector": []string{"n-"}, "strategy": obj{"type": "leastPing"}, "fallbackTag": "n-1"}},
		"least load": {"burstObservatory": burst, "balancer": obj{"selector": []string{"n-"}, "strategy": obj{"type": "leastLoad", "settings": obj{"expected": 1, "maxRTT": "3s", "tolerance": 0.5,
			"baselines": []string{"500ms", "1s"}}}, "fallbackTag": "n-1"}},
		"random without the dead": {"observatory": watch, "balancer": obj{"selector": []string{"n-"}, "fallbackTag": "n-1"}},
	} {
		t.Run(name+" finds the living", func(t *testing.T) {
			set, id := thirdSet(t, thirdCase{from: x(o, client("n-1", dead, nil, nil), client("n-2", plain, nil, nil), client("n-3", dead, nil, nil))})
			defer set.Close()
			g, err := set.Outbound(id)
			if err != nil {
				t.Fatal(err)
			}
			good := 0
			for end := time.Now().Add(10 * time.Second); good < 10; time.Sleep(50 * time.Millisecond) {
				if err := nativeGet(e, g, "127.0.0.1"); err == nil {
					good++
				} else if good = 0; time.Now().After(end) {
					t.Fatal(err)
				}
			}
		})
	}
	t.Run("in the program", func(t *testing.T) {
		in := freePort(t)
		o := x(obj{"observatory": watch, "balancer": obj{"tag": "auto", "selector": []string{"n-"}, "strategy": obj{"type": "leastPing"}, "fallbackTag": "n-1"}},
			client("n-1", plain, mux(obj{"concurrency": 8}), nil), client("n-2", second, nil, obj{"network": "raw", "sockopt": obj{"dialerProxy": "bridge"}}), client("bridge", plain, nil, nil), direct)
		c := startCore(t, obj{"log": obj{"level": "error"}, "inbounds": []any{obj{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": in}}, "outbounds": []any{o}})
		if l := c.Engines(); len(l) != 1 || l[0].Engine != "uniconnect" {
			t.Fatalf("%+v", l)
		}
		for i := 0; i < 5; i++ {
			resp, err := httpVia(in, fmt.Sprintf("http://127.0.0.1:%d/small", e.httpPort), 1)
			if err != nil || len(resp) != len(e.small) {
				t.Fatalf("%d bytes, %v", len(resp), err)
			}
			time.Sleep(300 * time.Millisecond)
		}
	})
}
