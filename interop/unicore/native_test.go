package unicore

// The protocols of our own engine (package uni) against real servers: sing-box and Xray inbounds. A protocol replaces
// the one of the old engines only after it has passed here.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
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
	"github.com/parewes/uniconnect-core/v2/uni/wire"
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
	const ssUser = "MTIzNDU2Nzg5MDEyMzQ1Ng=="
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
			in("shadowsocks", "ss-aes128", obj{"method": "aes-128-gcm", "password": e2ePass}),
			in("shadowsocks", "ss-cc20", obj{"method": "chacha20-ietf-poly1305", "password": e2ePass}),
			in("shadowsocks", "ss-xcc20", obj{"method": "xchacha20-ietf-poly1305", "password": e2ePass}),
			in("shadowsocks", "ss-256", obj{"method": "2022-blake3-aes-256-gcm", "password": ss256}),
			in("shadowsocks", "ss-users", obj{"method": "2022-blake3-aes-128-gcm", "password": e2eSS128, "users": []any{obj{"name": "u", "password": ssUser}}}),
			in("http", "https", obj{"users": []any{obj{"username": "u", "password": e2ePass}}, "tls": e.serverTLS()}),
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
	cert := obj{"certificates": []any{obj{"certificateFile": e.certPath, "keyFile": e.keyPath, "oneTimeLoading": true}}}
	startXrayServer(t, obj{
		"log": obj{"loglevel": "error"},
		"inbounds": []any{
			xin("x-xhttp", "vless", clients, obj{"network": "xhttp", "xhttpSettings": obj{"path": "/x"}}),
			xin("x-xhttp-tls", "vless", clients, obj{"network": "xhttp", "xhttpSettings": obj{"path": "/xt"}, "security": "tls", "tlsSettings": cert}),
			xin("x-xhttp-reality", "vless", clients, obj{"network": "xhttp", "xhttpSettings": obj{"path": "/xr"}, "security": "reality", "realitySettings": reality}),
			xin("x-ws-tls", "vless", clients, obj{"network": "ws", "wsSettings": obj{"path": "/wt"}, "security": "tls", "tlsSettings": cert}),
			xin("x-upgrade-tls", "vless", clients, obj{"network": "httpupgrade", "httpupgradeSettings": obj{"path": "/ut"}, "security": "tls", "tlsSettings": cert}),
			xin("x-grpc-plain", "vless", clients, obj{"network": "grpc", "grpcSettings": obj{"serviceName": "gp"}}),
			xin("x-grpc-reality", "vless", clients, obj{"network": "grpc", "grpcSettings": obj{"serviceName": "gr"}, "security": "reality", "realitySettings": reality}),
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
	tj := func(t *tlsx.Config) func() (uni.Outbound, error) {
		return func() (uni.Outbound, error) {
			return trojan.New(trojan.Config{Server: at("trojan"), Password: e2ePass, Stream: stream.Config{TLS: t}}, direct)
		}
	}
	pin := func(change byte) *tlsx.Config {
		block, _ := pem.Decode([]byte(e.certPEM))
		sum := sha256.Sum256(block.Bytes)
		sum[0] ^= change
		return &tlsx.Config{ServerName: "test.local", Fingerprint: "chrome", PinnedSHA256: [][]byte{sum[:]}}
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(e.certPEM))
	type nativeCase struct {
		name string
		make func() (uni.Outbound, error)
		udp  bool
	}
	cases := []nativeCase{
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

		// combinations that subscriptions are full of
		{"vless-ws-tls", vl("x-ws-tls", "", stream.Config{Type: "ws", Path: "/wt", TLS: plainTLS()}), true},
		{"vless-ws-tls-chrome", vl("x-ws-tls", "", stream.Config{Type: "ws", Path: "/wt?ed=2048", TLS: chrome()}), true},
		{"vless-httpupgrade-tls-chrome", vl("x-upgrade-tls", "", stream.Config{Type: "httpupgrade", Path: "/ut", TLS: chrome()}), true},
		{"vless-grpc-plain", vl("x-grpc-plain", "", stream.Config{Type: "grpc", ServiceName: "gp"}), true},
		{"vless-grpc-multi", vl("x-grpc-plain", "", stream.Config{Type: "grpc", ServiceName: "gp", MultiMode: true}), true},
		{"vless-grpc-reality", vl("x-grpc-reality", "", stream.Config{Type: "grpc", ServiceName: "gr", TLS: real()}), true},
		{"vless-xhttp-tls-auto", vl("x-xhttp-tls", "", stream.Config{Type: "xhttp", Path: "/xt", TLS: chrome()}), true},
		{"vless-xhttp-tls-h1", vl("x-xhttp-tls", "", stream.Config{Type: "xhttp", Path: "/xt", TLS: &tlsx.Config{ServerName: "test.local", Insecure: true, ALPN: []string{"http/1.1"}}}), true},
		{"vless-xhttp-xmux", vl("x-xhttp-tls", "", stream.Config{Type: "xhttp", Path: "/xt", TLS: chrome(), XHTTP: &stream.XHTTP{Mode: "packet-up", NoGRPCHeader: true,
			XPaddingBytes: stream.Range{From: 100, To: 200}, ScMaxEachPostBytes: stream.Range{From: 50000, To: 90000}, ScMinPostsIntervalMs: stream.Range{From: 5, To: 10},
			Xmux: stream.Reuse{MaxConnections: stream.Range{From: 2, To: 3}, CMaxReuseTimes: stream.Range{From: 2, To: 3}, HMaxRequestTimes: stream.Range{From: 20, To: 30},
				HMaxReusableSecs: stream.Range{From: 60, To: 90}}}}), true},
		{"vless-xhttp-download", vl("x-xhttp-tls", "", stream.Config{Type: "xhttp", Path: "/xt", TLS: chrome(), XHTTP: &stream.XHTTP{Mode: "packet-up",
			Download: &stream.Config{Type: "xhttp", Path: "/xt", TLS: plainTLS()}, DownloadServer: at("x-xhttp-tls")}}), true},
		{"trojan-pinned-certificate", tj(pin(0)), true},
		{"trojan-own-roots", tj(&tlsx.Config{ServerName: "test.local", RootCAs: roots}), true},
		{"trojan-own-roots-chrome", tj(&tlsx.Config{ServerName: "test.local", RootCAs: roots, Fingerprint: "chrome"}), true},
		{"shadowsocks-aes-128", shadow("ss-aes128", "aes-128-gcm", e2ePass), true},
		{"shadowsocks-chacha20", shadow("ss-cc20", "chacha20-ietf-poly1305", e2ePass), true},
		{"shadowsocks-xchacha20", shadow("ss-xcc20", "xchacha20-ietf-poly1305", e2ePass), true},
		{"shadowsocks-2022-aes-256", shadow("ss-256", "2022-blake3-aes-256-gcm", ss256), true},
		{"shadowsocks-2022-user-key", shadow("ss-users", "2022-blake3-aes-128-gcm", e2eSS128+":"+ssUser), true},
		{"https-proxy", func() (uni.Outbound, error) {
			return proxy.NewHTTP(proxy.Config{Server: at("https"), Username: "u", Password: e2ePass, TLS: plainTLS()}, direct)
		}, false},
	}
	for _, name := range []string{"firefox", "safari", "ios", "edge", "random"} {
		r := real()
		r.Fingerprint = name
		cases = append(cases,
			nativeCase{"fingerprint-" + name + "-reality-vision", vl("vless-reality", vision, stream.Config{TLS: r}), true},
			nativeCase{"fingerprint-" + name + "-tls", tj(&tlsx.Config{ServerName: "test.local", Insecure: true, Fingerprint: name}), true},
			nativeCase{"fingerprint-" + name + "-ws", vl("x-ws-tls", "", stream.Config{Type: "ws", Path: "/wt", TLS: &tlsx.Config{ServerName: "test.local", Insecure: true, Fingerprint: name}}), true})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o, err := c.make()
			if err != nil {
				t.Fatal(err)
			}
			defer o.Close()
			nativeTCP(t, e, o)
			if c.udp {
				nativeUDP(t, o, uni.NewTarget("127.0.0.1", uint16(e.udpPort)))
				nativeNamed(t, o, uni.NewTarget("localhost", uint16(e.udpPort)))
				nativeSilent(t, o)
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
	t.Run("wireguard with reserved bytes", func(t *testing.T) {
		via := &warp{}
		o, err := wg.New(wg.Config{PrivateKey: e.wgCliPriv, Addresses: []string{"10.77.0.2/32"},
			Peers: []wg.Peer{{Server: at("wg"), PublicKey: e.wgSrvPub, Reserved: []byte{1, 2, 3}}}}, via)
		if err != nil {
			t.Fatal(err)
		}
		defer o.Close()
		nativeHTTP(t, e, o, "10.77.0.1")
		if sent, bad := via.sent.Load(), via.bad.Load(); sent == 0 || bad > 0 {
			t.Fatalf("%d packets of %d without the reserved bytes", bad, sent)
		}
	})
	t.Run("hysteria2 changes ports", func(t *testing.T) {
		via := &mapper{to: at("hy2").Port, ports: map[uint16]bool{}}
		o, err := hysteria2.New(hysteria2.Config{Server: at("hy2"), Password: e2ePass, TLS: *plainTLS(), Ports: []string{"20000-29999"}, HopMin: 5 * time.Second}, via)
		if err != nil {
			t.Fatal(err)
		}
		defer o.Close()
		for end := time.Now().Add(11 * time.Second); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
			if err := nativeGet(e, o, "127.0.0.1"); err != nil {
				t.Fatal(err)
			}
		}
		via.mu.Lock()
		defer via.mu.Unlock()
		if len(via.ports) != 3 {
			t.Fatalf("%d ports in 11 seconds, one every 5 is due", len(via.ports))
		}
	})
	t.Run("half-closed", func(t *testing.T) { // a program says "that is all" and waits for the answer
		late, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer late.Close()
		go func() {
			for {
				c, err := late.Accept()
				if err != nil {
					return
				}
				go func() {
					b, _ := io.ReadAll(c)
					_, _ = c.Write(b)
					_ = c.Close()
				}()
			}
		}()
		wanted := map[string]bool{"vless": true, "vless-reality-vision": true, "trojan": true, "shadowsocks-aead": true, "shadowsocks-2022-aes": true,
			"socks5": true, "http": true, "hysteria2": true, "tuic": true}
		for _, c := range cases {
			if !wanted[c.name] {
				continue
			}
			t.Run(c.name, func(t *testing.T) {
				o, err := c.make()
				if err != nil {
					t.Fatal(err)
				}
				defer o.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				c, err := o.DialTCP(ctx, uni.NewTarget("127.0.0.1", uint16(late.Addr().(*net.TCPAddr).Port)))
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
				if _, err := c.Write([]byte("question")); err != nil {
					t.Fatal(err)
				}
				if err := wire.CloseWrite(c); err != nil {
					t.Fatal(err)
				}
				if got, err := io.ReadAll(c); string(got) != "question" {
					t.Fatalf("%q, %v", got, err)
				}
			})
		}
	})
	t.Run("another certificate than the pinned one", func(t *testing.T) {
		nativeRefused(t, e, tj(pin(1)))
	})
	t.Run("a certificate nobody has signed", func(t *testing.T) {
		nativeRefused(t, e, tj(&tlsx.Config{ServerName: "test.local", Fingerprint: "chrome"}))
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

func nativeRefused(t *testing.T, e *e2eEnv, open func() (uni.Outbound, error)) {
	t.Helper()
	o, err := open()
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
}

// mapper sends everything to one port and remembers which ones were meant, like the redirection of a Hysteria server.
type mapper struct {
	uni.Direct
	to    uint16
	mu    sync.Mutex
	ports map[uint16]bool
}

type mapped struct {
	uni.PacketConn
	to uint16
}

func (m *mapper) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	m.mu.Lock()
	m.ports[first.Port] = true
	m.mu.Unlock()
	pc, err := m.Direct.ListenUDP(ctx, first)
	if err != nil {
		return nil, err
	}
	return &mapped{pc, m.to}, nil
}

func (m *mapped) WriteTo(p []byte, to uni.Target) (int, error) {
	to.Port = m.to
	return m.PacketConn.WriteTo(p, to)
}

// warp stands between a client and a plain WireGuard server as a server of WARP would: the reserved bytes must be there on
// the way up, and it puts some on the way down.
type warp struct {
	uni.Direct
	sent, bad atomic.Int32
}

type warpConn struct {
	uni.PacketConn
	w *warp
}

func (w *warp) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	pc, err := w.Direct.ListenUDP(ctx, first)
	if err != nil {
		return nil, err
	}
	return &warpConn{pc, w}, nil
}

func (c *warpConn) WriteTo(p []byte, to uni.Target) (int, error) {
	c.w.sent.Add(1)
	if !bytes.Equal(p[1:4], []byte{1, 2, 3}) {
		c.w.bad.Add(1)
	}
	q := bytes.Clone(p)
	q[1], q[2], q[3] = 0, 0, 0
	return c.PacketConn.WriteTo(q, to)
}

func (c *warpConn) ReadFrom(p []byte) (int, uni.Target, error) {
	n, from, err := c.PacketConn.ReadFrom(p)
	if n > 3 {
		p[1], p[2], p[3] = 1, 2, 3
	}
	return n, from, err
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

// nativeNamed: the server has to find the address itself. The answer may come from the name or from the address.
func nativeNamed(t *testing.T, o uni.Outbound, echo uni.Target) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pc, err := o.ListenUDP(ctx, echo)
	if err != nil {
		t.Fatalf("udp by name: %v", err)
	}
	defer pc.Close()
	stop := time.AfterFunc(15*time.Second, func() { _ = pc.Close() })
	defer stop.Stop()
	buf := make([]byte, 2048)
	for _, text := range []string{"the first packet", "the second packet"} {
		if _, err := pc.WriteTo([]byte(text), echo); err != nil {
			t.Fatalf("udp by name: %v", err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, from, err := pc.ReadFrom(buf); err != nil || string(buf[:n]) != text {
			t.Fatalf("udp by name: %q from %s, %v", buf[:n], from, err)
		}
	}
}

// nativeSilent: nobody answers, and a read has to end when its time is over.
func nativeSilent(t *testing.T, o uni.Outbound) {
	t.Helper()
	deaf, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer deaf.Close()
	to := uni.NewTarget("127.0.0.1", uint16(deaf.LocalAddr().(*net.UDPAddr).Port))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pc, err := o.ListenUDP(ctx, to)
	if err != nil {
		t.Fatalf("udp to nobody: %v", err)
	}
	defer pc.Close()
	if _, err := pc.WriteTo([]byte("is anybody here?"), to); err != nil {
		t.Fatalf("udp to nobody: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	done := make(chan error, 1)
	go func() { _, _, err := pc.ReadFrom(make([]byte, 2048)); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("udp to nobody: a packet has come")
		}
	case <-time.After(5 * time.Second):
		t.Error("udp to nobody: the read does not end when its time is over")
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
