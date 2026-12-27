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
	"testing"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/proto/proxy"
	"github.com/parewes/uniconnect-core/v2/uni/proto/ss"
	"github.com/parewes/uniconnect-core/v2/uni/proto/trojan"
	"github.com/parewes/uniconnect-core/v2/uni/proto/vless"
	"github.com/parewes/uniconnect-core/v2/uni/proto/vmess"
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
			in("socks", "socks", obj{"users": []any{obj{"username": "u", "password": e2ePass}}}),
			in("http", "http", obj{"users": []any{obj{"username": "u", "password": e2ePass}}}),
		},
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
	for i := 0; i < 2; i++ {
		resp, err := cl.Get(fmt.Sprintf("http://127.0.0.1:%d/body", e.httpPort))
		if err != nil {
			t.Fatalf("tcp: %v", err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || !bytes.Equal(got, e.body) {
			t.Fatalf("tcp: %d bytes of %d, %v", len(got), len(e.body), err)
		}
	}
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
