package unicore

// The protocols of our own engine (package uni) against real servers: sing-box and Xray inbounds. A protocol replaces
// the one of the old engines only after it has passed here.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/proto/anytls"
	"github.com/parewes/uniconnect-core/v2/uni/proto/hysteria2"
	"github.com/parewes/uniconnect-core/v2/uni/proto/proxy"
	"github.com/parewes/uniconnect-core/v2/uni/proto/ss"
	"github.com/parewes/uniconnect-core/v2/uni/proto/trojan"
	"github.com/parewes/uniconnect-core/v2/uni/proto/tuic"
	"github.com/parewes/uniconnect-core/v2/uni/proto/vless"
	"github.com/parewes/uniconnect-core/v2/uni/proto/vmess"
	"github.com/parewes/uniconnect-core/v2/uni/proto/wg"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
)

func TestNativeEngine(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e")
	}
	e := newEnv(t)
	port := map[string]int{}
	at := func(tag string) uni.Target {
		if port[tag] == 0 {
			port[tag] = freePort(t)
		}
		return uni.NewTarget("127.0.0.1", uint16(port[tag]))
	}
	const ss256 = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI="
	in := func(typ, tag string, extra obj) obj {
		o := obj{"type": typ, "tag": tag, "listen": "127.0.0.1", "listen_port": int(at(tag).Port)}
		for k, v := range extra {
			o[k] = v
		}
		return o
	}
	users := []any{obj{"uuid": e2eUUID}}
	startCore(t, obj{
		"log": obj{"level": "error"},
		"inbounds": []any{
			in("vless", "vless", obj{"users": users}),
			in("vless", "vless-reality", obj{"users": []any{obj{"uuid": e2eUUID, "flow": "xtls-rprx-vision"}},
				"tls": obj{"enabled": true, "server_name": "test.local", "reality": obj{"enabled": true,
					"handshake": obj{"server": "127.0.0.1", "server_port": e.tlsTargetPort}, "private_key": e.realityPriv, "short_id": []string{"ab"}}}}),
			in("vless", "vless-vision-tls", obj{"users": []any{obj{"uuid": e2eUUID, "flow": "xtls-rprx-vision"}}, "tls": e.serverTLS()}),
			in("vless", "vless-upgrade", obj{"users": users, "transport": obj{"type": "httpupgrade", "path": "/up"}}),
			in("vless", "vless-h2", obj{"users": users, "tls": e.serverTLS("h2"), "transport": obj{"type": "http", "path": "/h2"}}),
			in("vmess", "vmess", obj{"users": users}),
			in("trojan", "trojan", obj{"users": []any{obj{"password": e2ePass}}, "tls": e.serverTLS()}),
			in("shadowsocks", "ss-old", obj{"method": "aes-256-gcm", "password": e2ePass}),
			in("shadowsocks", "ss-128", obj{"method": "2022-blake3-aes-128-gcm", "password": e2eSS128}),
			in("shadowsocks", "ss-chacha", obj{"method": "2022-blake3-chacha20-poly1305", "password": ss256}),
			in("hysteria2", "hy2", obj{"users": []any{obj{"password": e2ePass}}, "tls": e.serverTLS("h3")}),
			in("hysteria2", "hy2-obfs", obj{"users": []any{obj{"password": e2ePass}}, "tls": e.serverTLS("h3"), "obfs": obj{"type": "salamander", "password": "o"}}),
			in("hysteria2", "hy2-gecko", obj{"users": []any{obj{"password": e2ePass}}, "tls": e.serverTLS("h3"), "obfs": obj{"type": "gecko", "password": "o"}}),
			in("tuic", "tuic", obj{"users": []any{obj{"uuid": e2eUUID, "password": e2ePass}}, "congestion_control": "bbr", "tls": e.serverTLS("h3")}),
			in("tuic", "tuic-early", obj{"users": []any{obj{"uuid": e2eUUID, "password": e2ePass}}, "zero_rtt_handshake": true, "tls": e.serverTLS("h3")}),
			in("anytls", "anytls", obj{"users": []any{obj{"name": "u", "password": e2ePass}}, "tls": e.serverTLS()}),
			in("socks", "socks", obj{"users": []any{obj{"username": "u", "password": e2ePass}}}),
			in("http", "http", obj{"users": []any{obj{"username": "u", "password": e2ePass}}}),
		},
		"endpoints": []any{obj{"type": "wireguard", "tag": "wg-srv", "system": false, "address": []string{"10.77.0.1/32"}, "private_key": e.wgSrvPriv, "listen_port": int(at("wg").Port),
			"peers": []any{obj{"public_key": e.wgCliPub, "allowed_ips": []string{"10.77.0.2/32"}}}}},
		"outbounds": []any{obj{"type": "direct", "tag": "direct"}},
	})

	xin := func(tag, proto string, settings, stream obj) obj {
		return obj{"tag": tag, "listen": "127.0.0.1", "port": int(at(tag).Port), "protocol": proto, "settings": settings, "streamSettings": stream}
	}
	clients := obj{"clients": []any{obj{"id": e2eUUID}}, "decryption": "none"}
	reality := obj{"dest": fmt.Sprintf("127.0.0.1:%d", e.tlsTargetPort), "serverNames": []string{"test.local"}, "privateKey": e.realityPriv, "shortIds": []string{"ab"}}
	cert := obj{"certificates": []any{obj{"certificateFile": e.certPath, "keyFile": e.keyPath}}}
	startXrayServer(t, obj{
		"log": obj{"loglevel": "error"},
		"inbounds": []any{
			xin("x-xhttp", "vless", clients, obj{"network": "xhttp", "xhttpSettings": obj{"path": "/x"}}),
			xin("x-xhttp-tls", "vless", clients, obj{"network": "xhttp", "xhttpSettings": obj{"path": "/xt"}, "security": "tls", "tlsSettings": cert}),
			xin("x-xhttp-reality", "vless", clients, obj{"network": "xhttp", "xhttpSettings": obj{"path": "/xr"}, "security": "reality", "realitySettings": reality}),
			xin("x-ws", "vmess", obj{"clients": []any{obj{"id": e2eUUID}}}, obj{"network": "ws", "wsSettings": obj{"path": "/ws"}}),
			xin("x-grpc", "trojan", obj{"clients": []any{obj{"password": e2ePass}}}, obj{"network": "grpc", "grpcSettings": obj{"serviceName": "g"}, "security": "tls", "tlsSettings": cert}),
		},
		"outbounds": []any{obj{"protocol": "freedom", "settings": obj{"firewall": []any{obj{"action": "allow"}}}}},
	})

	direct := &uni.Direct{}
	key, err := base64.RawURLEncoding.DecodeString(e.realityPub)
	if err != nil {
		t.Fatal(err)
	}
	plainTLS := func() *tlsx.Config { return &tlsx.Config{ServerName: "test.local", Insecure: true} }
	chrome := func() *tlsx.Config {
		return &tlsx.Config{ServerName: "test.local", Insecure: true, Fingerprint: "chrome"}
	}
	real := func() *tlsx.Config {
		return &tlsx.Config{ServerName: "test.local", Fingerprint: "chrome", Reality: &tlsx.Reality{PublicKey: key, ShortID: []byte{0xab}}}
	}
	vl := func(tag, flow string, s stream.Config) func() (uni.Outbound, error) {
		return func() (uni.Outbound, error) {
			return vless.New(vless.Config{Server: at(tag), ID: e2eUUID, Flow: flow, Stream: s}, direct)
		}
	}
	xh := func(mode string) *stream.XHTTP { return &stream.XHTTP{Mode: mode} }
	vm := func(tag, security string, plain bool, s stream.Config) func() (uni.Outbound, error) {
		return func() (uni.Outbound, error) {
			return vmess.New(vmess.Config{Server: at(tag), ID: e2eUUID, Security: security, PlainUDP: plain, Stream: s}, direct)
		}
	}
	shadow := func(tag, method, password string) func() (uni.Outbound, error) {
		return func() (uni.Outbound, error) {
			return ss.New(ss.Config{Server: at(tag), Method: method, Password: password}, direct)
		}
	}
	const vision = "xtls-rprx-vision"
	hy := func(tag string, more func(*hysteria2.Config)) func() (uni.Outbound, error) {
		return func() (uni.Outbound, error) {
			c := hysteria2.Config{Server: at(tag), Password: e2ePass, TLS: *plainTLS()}
			if more != nil {
				more(&c)
			}
			return hysteria2.New(c, direct)
		}
	}
	tu := func(more func(*tuic.Config)) func() (uni.Outbound, error) {
		return func() (uni.Outbound, error) {
			c := tuic.Config{Server: at("tuic"), ID: e2eUUID, Password: e2ePass, TLS: *plainTLS()}
			if more != nil {
				more(&c)
			}
			return tuic.New(c, direct)
		}
	}
	for _, c := range []struct {
		name string
		make func() (uni.Outbound, error)
		udp  bool
	}{
		{"vless", vl("vless", "", stream.Config{}), true},
		{"vless-plain-udp", func() (uni.Outbound, error) {
			return vless.New(vless.Config{Server: at("vless"), ID: e2eUUID, PlainUDP: true}, direct)
		}, true},
		{"vless-reality-vision", vl("vless-reality", vision, stream.Config{TLS: real()}), true},
		{"vless-vision-go-tls", vl("vless-vision-tls", vision, stream.Config{TLS: plainTLS()}), true},
		{"vless-vision-chrome", vl("vless-vision-tls", vision, stream.Config{TLS: chrome()}), true},
		{"vless-httpupgrade", vl("vless-upgrade", "", stream.Config{Type: "httpupgrade", Path: "/up"}), true},
		{"vless-h2", vl("vless-h2", "", stream.Config{Type: "http", Path: "/h2", TLS: plainTLS()}), true},
		{"vless-xhttp-h1", vl("x-xhttp", "", stream.Config{Type: "xhttp", Path: "/x"}), true},
		{"vless-xhttp-tls-packet-up", vl("x-xhttp-tls", "", stream.Config{Type: "xhttp", Path: "/xt", TLS: chrome(), XHTTP: xh("packet-up")}), true},
		{"vless-xhttp-tls-stream-up", vl("x-xhttp-tls", "", stream.Config{Type: "xhttp", Path: "/xt", TLS: chrome(), XHTTP: xh("stream-up")}), true},
		{"vless-xhttp-reality-stream-one", vl("x-xhttp-reality", "", stream.Config{Type: "xhttp", Path: "/xr", TLS: real()}), true},
		{"vmess-aes", vm("vmess", "aes-128-gcm", false, stream.Config{}), true},
		{"vmess-chacha", vm("vmess", "chacha20-poly1305", false, stream.Config{}), true},
		{"vmess-none", vm("vmess", "none", false, stream.Config{}), true},
		{"vmess-plain-udp", vm("vmess", "auto", true, stream.Config{}), true},
		{"vmess-ws", vm("x-ws", "auto", false, stream.Config{Type: "ws", Path: "/ws"}), false},
		{"vmess-ws-early-data", vm("x-ws", "auto", false, stream.Config{Type: "ws", Path: "/ws?ed=2048"}), false},
		{"trojan", func() (uni.Outbound, error) {
			return trojan.New(trojan.Config{Server: at("trojan"), Password: e2ePass, Stream: stream.Config{TLS: plainTLS()}}, direct)
		}, true},
		{"trojan-grpc", func() (uni.Outbound, error) {
			return trojan.New(trojan.Config{Server: at("x-grpc"), Password: e2ePass, Stream: stream.Config{Type: "grpc", ServiceName: "g", TLS: chrome()}}, direct)
		}, false},
		{"shadowsocks-aead", shadow("ss-old", "aes-256-gcm", e2ePass), true},
		{"shadowsocks-2022-aes", shadow("ss-128", "2022-blake3-aes-128-gcm", e2eSS128), true},
		{"shadowsocks-2022-chacha", shadow("ss-chacha", "2022-blake3-chacha20-poly1305", ss256), true},
		{"socks5", func() (uni.Outbound, error) {
			return proxy.NewSOCKS5(proxy.Config{Server: at("socks"), Username: "u", Password: e2ePass}, direct)
		}, true},
		{"http", func() (uni.Outbound, error) {
			return proxy.NewHTTP(proxy.Config{Server: at("http"), Username: "u", Password: e2ePass}, direct)
		}, false},
		{"hysteria2", hy("hy2", nil), true},
		{"hysteria2-brutal", hy("hy2", func(c *hysteria2.Config) { c.Up, c.Down = 50e6, 50e6 }), true},
		{"hysteria2-chrome", hy("hy2", func(c *hysteria2.Config) { c.TLS.Fingerprint = "chrome" }), true},
		{"hysteria2-port-list", hy("hy2", func(c *hysteria2.Config) { c.Ports = []string{fmt.Sprint(c.Server.Port)} }), true},
		{"hysteria2-salamander", hy("hy2-obfs", func(c *hysteria2.Config) { c.Obfs, c.ObfsPassword = "salamander", "o" }), true},
		{"hysteria2-gecko", hy("hy2-gecko", func(c *hysteria2.Config) { c.Obfs, c.ObfsPassword = "gecko", "o" }), true},
		{"tuic", tu(nil), true},
		{"tuic-bbr-udp-streams", tu(func(c *tuic.Config) { c.Congestion, c.UDPStreams = "bbr", true }), true},
		{"tuic-0rtt-refused", tu(func(c *tuic.Config) { c.EarlyData = true }), true},
		{"anytls", func() (uni.Outbound, error) {
			return anytls.New(anytls.Config{Server: at("anytls"), Password: e2ePass, Stream: stream.Config{TLS: chrome()}}, direct)
		}, true},
		{"chain: hysteria2 through shadowsocks", func() (uni.Outbound, error) {
			first, err := shadow("ss-128", "2022-blake3-aes-128-gcm", e2eSS128)()
			if err != nil {
				return nil, err
			}
			return hysteria2.New(hysteria2.Config{Server: at("hy2"), Password: e2ePass, TLS: *plainTLS()}, first)
		}, true},
		{"chain: trojan through vless-reality", func() (uni.Outbound, error) {
			first, err := vl("vless-reality", vision, stream.Config{TLS: real()})()
			if err != nil {
				return nil, err
			}
			return trojan.New(trojan.Config{Server: at("trojan"), Password: e2ePass, Stream: stream.Config{TLS: plainTLS()}}, first)
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, err := c.make()
			if err != nil {
				t.Fatal(err)
			}
			defer o.Close()
			nativeTCP(t, e, o)
			if c.udp {
				nativeUDP(t, o, uni.NewTarget("127.0.0.1", uint16(e.udpPort)))
			}
		})
	}

	// The protocols that keep one connection for everybody must open a new one after the network has gone and come back.
	for name, open := range map[string]func(uni.Dialer) (uni.Outbound, error){
		"hysteria2": func(via uni.Dialer) (uni.Outbound, error) {
			return hysteria2.New(hysteria2.Config{Server: at("hy2"), Password: e2ePass, TLS: *plainTLS()}, via)
		},
		"tuic-0rtt": func(via uni.Dialer) (uni.Outbound, error) {
			return tuic.New(tuic.Config{Server: at("tuic-early"), ID: e2eUUID, Password: e2ePass, TLS: *plainTLS(), EarlyData: true}, via)
		},
		"anytls": func(via uni.Dialer) (uni.Outbound, error) {
			return anytls.New(anytls.Config{Server: at("anytls"), Password: e2ePass, Stream: stream.Config{TLS: chrome()}}, via)
		},
		"vless-h2": func(via uni.Dialer) (uni.Outbound, error) {
			return vless.New(vless.Config{Server: at("vless-h2"), ID: e2eUUID, Stream: stream.Config{Type: "http", Path: "/h2", TLS: plainTLS()}}, via)
		},
		"trojan-grpc": func(via uni.Dialer) (uni.Outbound, error) {
			return trojan.New(trojan.Config{Server: at("x-grpc"), Password: e2ePass, Stream: stream.Config{Type: "grpc", ServiceName: "g", TLS: chrome()}}, via)
		},
	} {
		t.Run("reconnect: "+name, func(t *testing.T) {
			via := &cutter{}
			o, err := open(via)
			if err != nil {
				t.Fatal(err)
			}
			defer o.Close()
			for i := 0; i < 4; i++ {
				for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) { // the loss is noticed at once, but not in no time
					if err = nativeGet(e, o, "127.0.0.1"); err == nil {
						break
					}
					if time.Now().After(end) {
						t.Fatalf("connection %d: %v", i+1, err)
					}
				}
				if n := via.cut(); n == 0 {
					t.Fatalf("connection %d: nothing was opened", i+1)
				}
			}
		})
	}

	t.Run("wireguard", func(t *testing.T) { // the server turns its own address in the tunnel into 127.0.0.1
		o, err := wg.New(wg.Config{PrivateKey: e.wgCliPriv, Addresses: []string{"10.77.0.2/32"}, Peers: []wg.Peer{{Server: at("wg"), PublicKey: e.wgSrvPub}}}, direct)
		if err != nil {
			t.Fatal(err)
		}
		defer o.Close()
		nativeHTTP(t, e, o, "10.77.0.1")
		nativeUDP(t, o, uni.NewTarget("10.77.0.1", uint16(e.udpPort)))
	})
	t.Run("hysteria2 with a wrong password", func(t *testing.T) {
		o, err := hysteria2.New(hysteria2.Config{Server: at("hy2"), Password: "wrong", TLS: *plainTLS()}, direct)
		if err != nil {
			t.Fatal(err)
		}
		defer o.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if c, err := o.DialTCP(ctx, uni.NewTarget("127.0.0.1", uint16(e.httpPort))); err == nil {
			_ = c.Close()
			t.Fatal("connected")
		}
	})
	t.Run("reality with a wrong key", func(t *testing.T) {
		bad := real()
		bad.Reality.PublicKey = bytes.Clone(key)
		bad.Reality.PublicKey[0] ^= 1
		o, err := vl("vless-reality", vision, stream.Config{TLS: bad})()
		if err != nil {
			t.Fatal(err)
		}
		defer o.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if c, err := o.DialTCP(ctx, uni.NewTarget("127.0.0.1", uint16(e.httpPort))); err == nil {
			_ = c.Close()
			t.Fatal("a server that has not proved itself was accepted")
		}
	})
}

// nativeTCP downloads over a connection whose dial context is already cancelled, twice: the second time over a shared
// HTTP connection, where the transport has one.
func nativeTCP(t *testing.T, e *e2eEnv, o uni.Outbound) {
	t.Helper()
	nativeHTTP(t, e, o, "127.0.0.1")
}

// cutter is a direct dialer that can break everything it has opened, as a lost network does.
type cutter struct {
	uni.Direct
	mu   sync.Mutex
	open []io.Closer
}

func (c *cutter) keep(x io.Closer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.open = append(c.open, x)
}

func (c *cutter) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	conn, err := c.Direct.DialTCP(ctx, to)
	if err == nil {
		c.keep(conn)
	}
	return conn, err
}

func (c *cutter) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	pc, err := c.Direct.ListenUDP(ctx, first)
	if err == nil {
		c.keep(pc)
	}
	return pc, err
}

func (c *cutter) cut() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.open)
	for _, x := range c.open {
		_ = x.Close()
	}
	c.open = nil
	return n
}

func nativeHTTP(t *testing.T, e *e2eEnv, o uni.Outbound, host string) {
	t.Helper()
	for i := 0; i < 2; i++ {
		if err := nativeGet(e, o, host); err != nil {
			t.Fatalf("tcp: %v", err)
		}
	}
}

func nativeGet(e *e2eEnv, o uni.Outbound, host string) error {
	cl := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			to, err := uni.ParseTarget(addr)
			if err != nil {
				return nil, err
			}
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			return o.DialTCP(ctx, to)
		}}}
	resp, err := cl.Get(fmt.Sprintf("http://%s:%d/body", host, e.httpPort))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil || !bytes.Equal(got, e.body) {
		return fmt.Errorf("%d bytes of %d, %v", len(got), len(e.body), err)
	}
	return nil
}

func nativeUDP(t *testing.T, o uni.Outbound, echo uni.Target) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pc, err := o.ListenUDP(ctx, echo)
	if err != nil {
		t.Fatalf("udp: %v", err)
	}
	defer pc.Close()
	stop := time.AfterFunc(10*time.Second, func() { _ = pc.Close() })
	defer stop.Stop()
	buf := make([]byte, 2048)
	for size := 100; size <= 1200; size += 550 { // the first packet opens the session, the others use it
		out := make([]byte, size)
		_, _ = rand.Read(out)
		if _, err := pc.WriteTo(out, echo); err != nil {
			t.Fatalf("udp: %v", err)
		}
		n, from, err := pc.ReadFrom(buf)
		if err != nil || !bytes.Equal(buf[:n], out) || from != echo {
			t.Fatalf("udp: %d bytes of %d from %s, %v", n, size, from, err)
		}
	}
}
