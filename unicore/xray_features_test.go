package unicore

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	sbtls "github.com/sagernet/sing-box/common/tls"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// nativeTLS opens a page over TLS 1.3 inside of the connection: that is when Vision drops its own encryption.
func nativeTLS(t *testing.T, e *e2eEnv, o uni.Outbound) {
	t.Helper()
	cl := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			to, err := uni.ParseTarget(addr)
			if err != nil {
				return nil, err
			}
			return o.DialTCP(ctx, to)
		}}}
	for i := 0; i < 2; i++ {
		resp, err := cl.Get(fmt.Sprintf("https://127.0.0.1:%d/body", e.tlsTargetPort))
		if err != nil {
			t.Fatalf("tls inside: %v", err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || !bytes.Equal(got, e.body) {
			t.Fatalf("tls inside: %d bytes of %d, %v", len(got), len(e.body), err)
		}
	}
}

// lossy is a line that loses packets.
type lossy struct {
	uni.Direct
	percent int
}

type lossyConn struct {
	uni.PacketConn
	percent int
}

func (l *lossy) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	pc, err := l.Direct.ListenUDP(ctx, first)
	if err != nil {
		return nil, err
	}
	return &lossyConn{pc, l.percent}, nil
}

func (c *lossyConn) WriteTo(p []byte, to uni.Target) (int, error) {
	if mrand.IntN(100) < c.percent {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, to)
}

func (c *lossyConn) ReadFrom(p []byte) (int, uni.Target, error) {
	for {
		n, from, err := c.PacketConn.ReadFrom(p)
		if err != nil || mrand.IntN(100) >= c.percent {
			return n, from, err
		}
	}
}

// overheard remembers what goes to the server.
type overheard struct {
	uni.Direct
	mu   sync.Mutex
	sent []byte
}

type overheardConn struct {
	net.Conn
	by *overheard
}

func (o *overheard) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	c, err := o.Direct.DialTCP(ctx, to)
	if err != nil {
		return nil, err
	}
	return &overheardConn{c, o}, nil
}

func (c *overheardConn) Write(p []byte) (int, error) {
	c.by.mu.Lock()
	c.by.sent = append(c.by.sent, p...)
	c.by.mu.Unlock()
	return c.Conn.Write(p)
}

func echKeys(t *testing.T) (list, keys []byte, listPEM, keysPEM string) {
	t.Helper()
	listPEM, keysPEM, err := sbtls.ECHKeygenDefault("public.example")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := pem.Decode([]byte(listPEM))
	b, _ := pem.Decode([]byte(keysPEM))
	return a.Bytes, b.Bytes, listPEM, keysPEM
}

// echDNS has the keys of every name.
func echDNS(t *testing.T, list []byte) (port int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, q *mdns.Msg) {
		r := new(mdns.Msg)
		r.SetReply(q)
		if q.Question[0].Qtype == mdns.TypeHTTPS {
			r.Answer = []mdns.RR{&mdns.HTTPS{SVCB: mdns.SVCB{Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeHTTPS, Class: mdns.ClassINET, Ttl: 300},
				Priority: 1, Target: ".", Value: []mdns.SVCBKeyValue{&mdns.SVCBAlpn{Alpn: []string{"h2"}}, &mdns.SVCBECHConfig{ECH: list}}}}}
		}
		_ = w.WriteMsg(r)
	})}
	go func() { _ = s.ActivateAndServe() }()
	t.Cleanup(func() { _ = s.Shutdown() })
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// TestXrayFeatures: what only Xray had, against its own server.
func TestXrayFeatures(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e")
	}
	e := newEnv(t)
	b64 := base64.RawURLEncoding.EncodeToString
	own, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	post, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xSecret, xPublic := b64(own.Bytes()), b64(own.PublicKey().Bytes())
	pSecret, pPublic := b64(post.Bytes()), b64(post.EncapsulationKey().Bytes())
	list, keys, listPEM, keysPEM := echKeys(t)
	otherList, _, _, _ := echKeys(t)
	std := base64.StdEncoding.EncodeToString

	var inbounds []any
	server := func(udp bool, user obj, decryption string, stream obj) int {
		port := 0
		if udp {
			port = freeUDPPort(t)
		} else {
			port = freePort(t)
		}
		u := obj{"id": e2eUUID}
		for k, v := range user {
			u[k] = v
		}
		inbounds = append(inbounds, obj{"listen": "127.0.0.1", "port": port, "protocol": "vless", "settings": obj{"clients": []any{u}, "decryption": decryption}, "streamSettings": stream})
		return port
	}
	client := func(at int, more obj, stream obj) obj {
		s := obj{"address": "127.0.0.1", "port": at, "id": e2eUUID, "encryption": "none"}
		for k, v := range more {
			s[k] = v
		}
		return obj{"type": "xray", "tag": "x", "outbounds": []any{obj{"protocol": "vless", "settings": s, "streamSettings": stream}}}
	}
	var cases []thirdCase
	add := func(c thirdCase) { cases = append(cases, c) }
	raw := obj{"network": "raw"}
	cert := func(more obj) obj {
		o := obj{"certificates": []any{obj{"certificateFile": e.certPath, "keyFile": e.keyPath, "oneTimeLoading": true}}}
		for k, v := range more {
			o[k] = v
		}
		return o
	}
	insecure := func(more obj) obj {
		o := obj{"serverName": "test.local", "allowInsecure": true, "fingerprint": "chrome"}
		for k, v := range more {
			o[k] = v
		}
		return o
	}

	// ---------- VLESS Encryption ----------
	vision := obj{"flow": "xtls-rprx-vision"}
	for _, mode := range []string{"native", "xorpub", "random"} {
		for name, k := range map[string][2]string{"x25519": {xSecret, xPublic}, "ml-kem": {pSecret, pPublic}, "a relay": {xSecret + "." + pSecret, xPublic + "." + pPublic}} {
			at := server(false, nil, "mlkem768x25519plus."+mode+".600s."+k[0], raw)
			for _, rtt := range []string{"0rtt", "1rtt"} {
				add(thirdCase{name: "encryption " + mode + " " + name + " " + rtt, udp: true, again: name == "x25519",
					from: client(at, obj{"encryption": "mlkem768x25519plus." + mode + "." + rtt + "." + k[1]}, raw)})
			}
		}
		at := server(false, vision, "mlkem768x25519plus."+mode+".600s."+xSecret, raw)
		add(thirdCase{name: "encryption " + mode + " vision", udp: true, inner: true,
			from: client(at, obj{"encryption": "mlkem768x25519plus." + mode + ".0rtt." + xPublic, "flow": "xtls-rprx-vision"}, raw)})
	}
	const pad = "100-200-900.90-0-30.50-0-500"
	at := server(false, nil, "mlkem768x25519plus.native.600s."+pad+"."+xSecret, raw)
	add(thirdCase{name: "encryption with other padding", from: client(at, obj{"encryption": "mlkem768x25519plus.native.1rtt." + pad + "." + xPublic}, raw)})
	add(thirdCase{name: "encryption with another key", bad: true, from: client(at, obj{"encryption": "mlkem768x25519plus.native.1rtt." + b64(other.PublicKey().Bytes())}, raw)})
	tlsRaw := obj{"network": "raw", "security": "tls", "tlsSettings": cert(nil)}
	at = server(false, vision, "mlkem768x25519plus.native.600s."+xSecret, tlsRaw)
	add(thirdCase{name: "encryption vision tls", udp: true, inner: true, from: client(at, obj{"encryption": "mlkem768x25519plus.native.0rtt." + xPublic, "flow": "xtls-rprx-vision"},
		obj{"network": "raw", "security": "tls", "tlsSettings": insecure(nil)})})
	at = server(false, vision, "mlkem768x25519plus.random.600s."+xSecret, obj{"network": "xhttp", "xhttpSettings": obj{"path": "/e"}})
	add(thirdCase{name: "encryption vision xhttp", udp: true, inner: true, from: client(at, obj{"encryption": "mlkem768x25519plus.random.0rtt." + xPublic, "flow": "xtls-rprx-vision"},
		obj{"network": "xhttp", "xhttpSettings": obj{"path": "/e"}})})

	// ---------- mKCP ----------
	mask := func(header, value string) obj {
		return obj{"type": "mkcp-legacy", "settings": obj{"header": header, "value": value}}
	}
	kcp := func(masks ...any) obj {
		o := obj{"network": "kcp", "kcpSettings": obj{}}
		if len(masks) > 0 {
			o["finalmask"] = obj{"udp": masks}
		}
		return o
	}
	for name, s := range map[string]obj{
		"plain": kcp(), "simple": kcp(mask("", "")), "password": kcp(mask("", "seed")), "wechat": kcp(mask("", ""), mask("wechat", "")),
		"dns": kcp(mask("", "seed"), mask("dns", "example.com")), "dtls": kcp(mask("", "seed"), mask("dtls", "")), "srtp": kcp(mask("", ""), mask("srtp", "")),
		"utp": kcp(mask("", ""), mask("utp", "")), "wireguard": kcp(mask("", ""), mask("wireguard", "")), "header alone": kcp(mask("srtp", "")),
	} {
		if raceDetector && (name == "wechat" || name == "srtp" || name == "dtls" || name == "header alone") {
			continue // all connections to the server share the counter of the mask there, without a lock
		}
		at := server(true, nil, "none", s)
		add(thirdCase{name: "mkcp " + name, udp: true, from: client(at, nil, s)})
		switch name {
		case "password":
			add(thirdCase{name: "mkcp losing packets", via: &lossy{percent: 10}, from: client(at, nil, s)})
			add(thirdCase{name: "mkcp link", link: fmt.Sprintf("vless://%s@127.0.0.1:%d?type=kcp&seed=seed#x", e2eUUID, at)})
			add(thirdCase{name: "mkcp wrong password", bad: true, from: client(at, nil, kcp(mask("", "no")))})
		case "dns":
			add(thirdCase{name: "mkcp link with a header", link: fmt.Sprintf("vless://%s@127.0.0.1:%d?type=mkcp&seed=seed&headerType=dns&host=example.com#x", e2eUUID, at)})
		}
	}
	options := obj{"network": "mkcp", "kcpSettings": obj{"mtu": 1200, "tti": 20, "uplinkCapacity": 50, "downlinkCapacity": 100, "cwndMultiplier": 2, "maxSendingWindow": 4 << 20}}
	add(thirdCase{name: "mkcp options", udp: true, from: client(server(true, nil, "none", options), nil, options)})
	at = server(true, nil, "none", obj{"network": "kcp", "security": "tls", "tlsSettings": cert(nil)})
	add(thirdCase{name: "mkcp tls", udp: true, from: client(at, nil, obj{"network": "kcp", "security": "tls", "tlsSettings": insecure(nil)})})

	// ---------- XHTTP ----------
	h3 := []string{"h3"}
	at = server(true, nil, "none", obj{"network": "xhttp", "xhttpSettings": obj{"path": "/q"}, "security": "tls", "tlsSettings": cert(obj{"alpn": h3})})
	for _, mode := range []string{"auto", "packet-up", "stream-up", "stream-one"} {
		add(thirdCase{name: "xhttp h3 " + mode, udp: true, again: mode == "auto", from: client(at, nil, obj{"network": "xhttp", "xhttpSettings": obj{"path": "/q", "mode": mode},
			"security": "tls", "tlsSettings": insecure(obj{"alpn": h3})})})
	}
	for name, x := range map[string]obj{
		"headers": {"xPaddingObfsMode": true, "xPaddingPlacement": "header", "xPaddingHeader": "X-Pad", "xPaddingMethod": "tokenish", "sessionIDPlacement": "query", "sessionIDKey": "sid",
			"seqPlacement": "header", "seqKey": "X-Num"},
		"cookies": {"xPaddingObfsMode": true, "xPaddingPlacement": "cookie", "xPaddingKey": "pad", "sessionIDPlacement": "cookie", "sessionIDKey": "sid", "seqPlacement": "cookie", "seqKey": "num",
			"uplinkDataPlacement": "cookie", "uplinkDataKey": "data", "uplinkHTTPMethod": "GET", "scMaxEachPostBytes": 3000, "mode": "packet-up"},
		"data in headers": {"uplinkDataPlacement": "header", "uplinkDataKey": "X-D", "scMaxEachPostBytes": 3000, "sessionIDTable": "Base62", "sessionIDLength": "16-20", "mode": "packet-up"},
		"query":           {"xPaddingObfsMode": true, "xPaddingPlacement": "query", "xPaddingKey": "pad", "uplinkHTTPMethod": "PUT", "seqPlacement": "query", "sessionIDPlacement": "header"},
	} {
		x["path"] = "/p"
		at := server(false, nil, "none", obj{"network": "xhttp", "xhttpSettings": x, "security": "tls", "tlsSettings": cert(nil)})
		add(thirdCase{name: "xhttp places: " + name, udp: true, from: client(at, nil, obj{"network": "xhttp", "xhttpSettings": x, "security": "tls", "tlsSettings": insecure(nil)})})
	}

	// ---------- ECH ----------
	dns := echDNS(t, list)
	hidden := map[string]int{}
	secure := func(alpn []string) obj { return cert(obj{"echServerKeys": std(keys), "alpn": alpn}) }
	hidden["raw"] = server(false, nil, "none", obj{"network": "raw", "security": "tls", "tlsSettings": secure([]string{"h2", "http/1.1"})})
	hidden["ws"] = server(false, nil, "none", obj{"network": "ws", "wsSettings": obj{"path": "/w"}, "security": "tls", "tlsSettings": secure([]string{"http/1.1"})})
	hidden["xhttp"] = server(false, nil, "none", obj{"network": "xhttp", "xhttpSettings": obj{"path": "/h"}, "security": "tls", "tlsSettings": secure([]string{"h2", "http/1.1"})})
	hidden["h3"] = server(true, nil, "none", obj{"network": "xhttp", "xhttpSettings": obj{"path": "/h"}, "security": "tls", "tlsSettings": secure(h3)})
	type hiddenCase struct {
		name, server string
		stream       obj
		bad          bool
	}
	var hiddenCases []hiddenCase
	for _, fp := range []string{"chrome", "firefox", "unsafe"} {
		hiddenCases = append(hiddenCases,
			hiddenCase{"raw " + fp, "raw", obj{"network": "raw", "security": "tls", "tlsSettings": insecure(obj{"fingerprint": fp, "echConfigList": std(list)})}, false},
			hiddenCase{"ws " + fp, "ws", obj{"network": "ws", "wsSettings": obj{"path": "/w"}, "security": "tls", "tlsSettings": insecure(obj{"fingerprint": fp, "echConfigList": std(list)})}, false},
			hiddenCase{"xhttp " + fp, "xhttp", obj{"network": "xhttp", "xhttpSettings": obj{"path": "/h"}, "security": "tls", "tlsSettings": insecure(obj{"fingerprint": fp, "echConfigList": std(list)})}, false})
	}
	hiddenCases = append(hiddenCases,
		hiddenCase{"h3", "h3", obj{"network": "xhttp", "xhttpSettings": obj{"path": "/h"}, "security": "tls", "tlsSettings": insecure(obj{"alpn": h3, "echConfigList": std(list)})}, false},
		hiddenCase{"keys from dns", "raw", obj{"network": "raw", "security": "tls", "tlsSettings": insecure(obj{"echConfigList": fmt.Sprintf("udp://127.0.0.1:%d", dns)})}, false},
		hiddenCase{"keys of another name", "raw", obj{"network": "raw", "security": "tls", "tlsSettings": insecure(obj{"echConfigList": fmt.Sprintf("keys.example+udp://127.0.0.1:%d", dns)})}, false},
		hiddenCase{"wrong keys", "raw", obj{"network": "raw", "security": "tls", "tlsSettings": insecure(obj{"echConfigList": std(otherList)})}, true},
		hiddenCase{"no dns", "raw", obj{"network": "raw", "security": "tls", "tlsSettings": insecure(obj{"echConfigList": fmt.Sprintf("udp://127.0.0.1:%d", freeUDPPort(t))})}, true})

	startXrayServer(t, obj{"log": obj{"loglevel": "error"}, "inbounds": inbounds,
		"outbounds": []any{obj{"protocol": "freedom", "settings": obj{"firewall": []any{obj{"action": "allow"}}}}}})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { runThird(t, e, c) })
		if c.again {
			t.Run("reconnect: "+c.name, func(t *testing.T) { reconnects(t, e, c) })
		}
	}
	for _, h := range hiddenCases {
		t.Run("ech "+h.name, func(t *testing.T) {
			via := &overheard{}
			runThird(t, e, thirdCase{from: client(hidden[h.server], nil, h.stream), via: via, udp: !h.bad, bad: h.bad})
			if bytes.Contains(via.sent, []byte("test.local")) {
				t.Error("the name has gone out in the open")
			}
			if h.server != "h3" && h.name != "no dns" && !bytes.Contains(via.sent, []byte("public.example")) {
				t.Error("no public name instead of it")
			}
		})
	}

	// the same with the servers and the words of sing-box and Clash
	hy, tj := freeUDPPort(t), freePort(t)
	withKeys := func(alpn ...string) obj {
		o := e.serverTLS(alpn...)
		o["ech"] = obj{"enabled": true, "key": strings.Split(strings.TrimSpace(keysPEM), "\n")}
		return o
	}
	startCore(t, obj{"log": obj{"level": "error"}, "inbounds": []any{
		obj{"type": "hysteria2", "tag": "hy", "listen": "127.0.0.1", "listen_port": hy, "users": []any{obj{"password": e2ePass}}, "tls": withKeys("h3")},
		obj{"type": "trojan", "tag": "tj", "listen": "127.0.0.1", "listen_port": tj, "users": []any{obj{"password": e2ePass}}, "tls": withKeys()},
	}, "outbounds": []any{obj{"type": "direct", "tag": "direct"}}})
	ech := clientTLS()
	ech["ech"] = obj{"enabled": true, "config": strings.Split(strings.TrimSpace(listPEM), "\n")}
	t.Run("ech hysteria2 of sing-box", func(t *testing.T) {
		runThird(t, e, thirdCase{udp: true, from: obj{"type": "hysteria2", "tag": "x", "server": "127.0.0.1", "server_port": hy, "password": e2ePass, "tls": ech}})
	})
	t.Run("ech trojan of clash", func(t *testing.T) {
		runThird(t, e, thirdCase{udp: true, from: obj{"type": "clash", "tag": "x", "proxy": obj{"name": "p", "type": "trojan", "server": "127.0.0.1", "port": tj, "password": e2ePass, "udp": true,
			"sni": "test.local", "skip-cert-verify": true, "ech-opts": obj{"enable": true, "config": std(list)}}}})
	})
	t.Run("ech with the dns of the program", func(t *testing.T) {
		in := freePort(t)
		hello := clientTLS()
		hello["ech"] = obj{"enabled": true}
		c := startCore(t, obj{
			"log":       obj{"level": "error"},
			"dns":       obj{"servers": []any{obj{"type": "udp", "tag": "d", "server": "127.0.0.1", "server_port": dns}}},
			"inbounds":  []any{obj{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": in}},
			"outbounds": []any{obj{"type": "trojan", "tag": "t", "server": "127.0.0.1", "server_port": tj, "password": e2ePass, "tls": hello}},
			"route":     obj{"final": "t", "default_domain_resolver": "d"},
		})
		if l := c.Engines(); len(l) != 1 || l[0].Engine != "uniconnect" {
			t.Fatalf("%+v", l)
		}
		got, err := httpVia(in, fmt.Sprintf("http://127.0.0.1:%d/body", e.httpPort), 2)
		if err != nil || !bytes.Equal(got, e.body) {
			t.Fatalf("%d bytes, %v", len(got), err)
		}
	})
}
