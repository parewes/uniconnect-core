package unicore

// End-to-end protocol tests: a server core (sing-box inbounds + an Xray server for transports that
// sing-box does not serve, + dnstt-server) and a client core with one outbound per protocol and engine.
// Every case downloads a random body over TCP and, where the protocol carries UDP, bounces a datagram
// off a local UDP echo server. Run: go test -tags "$(cat BUILD_TAGS)" ./unicore -run E2E -v

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/xtls/xray-core/core"
	xserial "github.com/xtls/xray-core/infra/conf/serial"
	"golang.org/x/net/proxy"

	"github.com/parewes/uniconnect-core/v2/native"

	// server side of Xray (inbounds are not needed by the core itself)
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
	_ "github.com/xtls/xray-core/proxy/vmess/inbound"
)

type obj = map[string]any

const (
	e2eUUID  = "b831381d-6324-4d53-ad4f-8cda48b30811"
	e2ePass  = "e2e-password"
	e2eSS128 = "8JCsPssfgS8tiRwiMlhARg=="
)

type e2eEnv struct {
	dir                     string
	certPath, keyPath       string
	certPEM                 string
	hostIP                  string // non-loopback address for L3 tunnels (WireGuard, OpenVPN)
	httpPort, udpPort       int
	body, small             []byte
	realityPriv, realityPub string
	wgSrvPriv, wgSrvPub     string
	wgCliPriv, wgCliPub     string
	tlsTargetPort           int // TLS 1.3 server that REALITY borrows its handshake from
}

type e2eCase struct {
	name string
	out  obj // client outbound or endpoint ("type" decides)
	udp  bool
	// small: use the small body (slow transports)
	small    bool
	endpoint bool
	extra    []obj // additional client outbounds (e.g. a detour)
	skip     string
}

// On Windows nothing in the tests listens on the network: a listener on 0.0.0.0 brings up the firewall dialog for
// every new test binary. The L3 tunnels then reach the test servers by the tunnel address of their server
// (sing-box turns it into 127.0.0.1). Elsewhere they use the address of the host.
const loopbackOnly = runtime.GOOS == "windows"

func listenHost() string {
	if loopbackOnly {
		return "127.0.0.1"
	}
	return "0.0.0.0"
}

// l3Target is where a case that carries IP packets finds the test servers.
func (e *e2eEnv) l3Target(name string) string {
	switch {
	case !strings.Contains(name, "wireguard") && !strings.Contains(name, "openvpn"):
		return "127.0.0.1"
	case !loopbackOnly:
		return e.hostIP
	case strings.Contains(name, "openvpn"):
		return "10.78.0.1"
	}
	return "10.77.0.1"
}

// Ports are only bound later, when a core starts: remember what has been handed out, or two inbounds can get the same one
// ("address already in use"). They are below those that the system takes for outgoing connections, for the same reason.
var handedTCP, handedUDP sync.Map

func somePort() int { return 20000 + mrand.IntN(12000) }

func freePort(t *testing.T) int {
	t.Helper()
	for {
		port := somePort()
		if _, taken := handedTCP.LoadOrStore(port, true); taken {
			continue
		}
		if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			l.Close()
			return port
		}
	}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	for {
		port := somePort()
		if _, taken := handedUDP.LoadOrStore(port, true); taken {
			continue
		}
		if c, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			c.Close()
			return port
		}
	}
}

func hostIP() string {
	if loopbackOnly {
		return ""
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast() {
			return n.IP.String()
		}
	}
	return ""
}

func x25519Pair(t *testing.T, enc *base64.Encoding) (string, string) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return enc.EncodeToString(k.Bytes()), enc.EncodeToString(k.PublicKey().Bytes())
}

func newEnv(t *testing.T) *e2eEnv {
	e := &e2eEnv{dir: t.TempDir(), hostIP: hostIP()}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test.local"},
		DNSNames:              []string{"test.local"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	e.certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
	e.certPath, e.keyPath = filepath.Join(e.dir, "cert.pem"), filepath.Join(e.dir, "key.pem")
	_ = os.WriteFile(e.certPath, []byte(e.certPEM), 0o600)
	_ = os.WriteFile(e.keyPath, keyPEM, 0o600)

	e.body = make([]byte, 512<<10)
	e.small = make([]byte, 24<<10)
	_, _ = rand.Read(e.body)
	_, _ = rand.Read(e.small)
	e.realityPriv, e.realityPub = x25519Pair(t, base64.RawURLEncoding)
	e.wgSrvPriv, e.wgSrvPub = x25519Pair(t, base64.StdEncoding)
	e.wgCliPriv, e.wgCliPub = x25519Pair(t, base64.StdEncoding)

	// HTTP target on all interfaces (L3 tunnels reach it by the host address)
	ln, err := net.Listen("tcp", listenHost()+":0")
	if err != nil {
		t.Fatal(err)
	}
	e.httpPort = ln.Addr().(*net.TCPAddr).Port
	mux := http.NewServeMux()
	mux.HandleFunc("/body", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(e.body) })
	mux.HandleFunc("/small", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(e.small) })
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	// UDP echo
	uc, err := net.ListenPacket("udp", listenHost()+":0")
	if err != nil {
		t.Fatal(err)
	}
	e.udpPort = uc.LocalAddr().(*net.UDPAddr).Port
	echo := func(uc net.PacketConn) {
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := uc.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = uc.WriteTo(buf[:n], from)
			}
		}()
		t.Cleanup(func() { _ = uc.Close() })
	}
	echo(uc)
	if six, err := net.ListenPacket("udp", fmt.Sprintf("[::1]:%d", e.udpPort)); err == nil { // "localhost" may be this one
		echo(six)
	}

	// TLS 1.3 target for REALITY
	cert, _ := tls.X509KeyPair([]byte(e.certPEM), keyPEM)
	tl, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	e.tlsTargetPort = tl.Addr().(*net.TCPAddr).Port
	tsrv := &http.Server{Handler: mux}
	go func() { _ = tsrv.Serve(tl) }()
	t.Cleanup(func() { _ = tsrv.Close() })
	return e
}

func (e *e2eEnv) serverTLS(alpn ...string) obj {
	o := obj{"enabled": true, "server_name": "test.local", "certificate_path": e.certPath, "key_path": e.keyPath}
	if len(alpn) > 0 {
		o["alpn"] = alpn
	}
	return o
}

func clientTLS(alpn ...string) obj {
	o := obj{"enabled": true, "server_name": "test.local", "insecure": true}
	if len(alpn) > 0 {
		o["alpn"] = alpn
	}
	return o
}

func startCore(t *testing.T, cfg obj) *Instance {
	t.Helper()
	return startCoreOn(t, cfg, false)
}

func startCoreOn(t *testing.T, cfg obj, oldEngines bool) *Instance {
	t.Helper()
	raw, _ := json.Marshal(cfg)
	inst, err := New(Options{Config: raw, Memory: MemoryOptions{Keep: true}, OldEngines: oldEngines})
	if err != nil {
		t.Fatalf("new core: %v\n%s", err, raw)
	}
	if err := inst.Start(); err != nil {
		t.Fatalf("start core: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return inst
}

func startXrayServer(t *testing.T, cfg obj) {
	t.Helper()
	raw, _ := json.Marshal(cfg)
	c, err := xserial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("xray server config: %v", err)
	}
	inst, err := core.New(c)
	if err != nil {
		t.Fatalf("xray server: %v", err)
	}
	if err := inst.Start(); err != nil {
		t.Fatalf("xray server start: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close() })
}

// dnsttServer builds dnstt-server from the module cache and starts it with the upstream given.
func dnsttServer(t *testing.T, domain string, upstreamPort int) (udpPort int, pubkey string, skip string) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		return 0, "", "go tool not found"
	}
	bin := filepath.Join(t.TempDir(), "dnstt-server")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, "www.bamsoftware.com/git/dnstt.git/dnstt-server")
	if out, err := build.CombinedOutput(); err != nil {
		return 0, "", "cannot build dnstt-server: " + strings.TrimSpace(string(out))
	}
	priv, pub := filepath.Join(t.TempDir(), "srv.key"), filepath.Join(t.TempDir(), "srv.pub")
	if out, err := exec.Command(bin, "-gen-key", "-privkey-file", priv, "-pubkey-file", pub).CombinedOutput(); err != nil {
		t.Fatalf("dnstt gen-key: %v %s", err, out)
	}
	pk, _ := os.ReadFile(pub)
	udpPort = freeUDPPort(t)
	cmd := exec.Command(bin, "-udp", fmt.Sprintf("127.0.0.1:%d", udpPort), "-privkey-file", priv, domain, fmt.Sprintf("127.0.0.1:%d", upstreamPort))
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	time.Sleep(300 * time.Millisecond)
	return udpPort, strings.TrimSpace(string(pk)), ""
}

func hasType(_ string, typ string) bool {
	switch typ {
	case C.TypeOpenVPNClient, C.TypeOpenVPNServer:
		return featureOpenVPN
	}
	return true
}

// Every case goes twice: the way the core chooses the engine, and with everything on sing-box, Xray and mihomo.
func TestE2EProtocols(t *testing.T)           { e2eProtocols(t, false, false) }
func TestE2EProtocolsOldEngines(t *testing.T) { e2eProtocols(t, true, false) }

// TestE2ENativeCore is the third way, and the one that matters: the client is UniConnect Core itself, with the same config that
// UniConnect Desktop would write. Only the servers are of others.
func TestE2ENativeCore(t *testing.T) { e2eProtocols(t, false, true) }

// notNative are the cases that UniConnect Core does without, see its registry of protocols.
var notNative = map[string]bool{"singbox/openvpn": true, "clash/openvpn": true, "singbox/dnstt": true}

func (e *e2eEnv) checkNative(t *testing.T, cases []e2eCase, ports map[string]int, config obj) {
	raw, _ := json.Marshal(config)
	// a rule that leads to a server which cannot be used is a mistake in the config, so these are not in it
	without := map[string]bool{}
	for _, c := range cases {
		if notNative[c.name] {
			for _, x := range append([]obj{c.out}, c.extra...) {
				tag, _ := x["tag"].(string)
				without[tag], without["in-"+tag] = true, true
			}
		}
	}
	var doc obj
	_ = json.Unmarshal(raw, &doc)
	drop := func(list any, field string) []any {
		all, _ := list.([]any)
		return slices.DeleteFunc(all, func(x any) bool { name, _ := x.(obj)[field].(string); return without[name] })
	}
	for _, name := range []string{"inbounds", "outbounds", "endpoints"} {
		doc[name] = drop(doc[name], "tag")
	}
	rules := doc["route"].(obj)
	rules["rules"] = drop(rules["rules"], "outbound")
	raw, _ = json.Marshal(doc)
	client, err := native.New(native.Options{Config: raw, Memory: native.MemoryOptions{Keep: true}})
	if err != nil {
		t.Fatalf("native core: %v", err)
	}
	if err := client.Start(); err != nil {
		t.Fatalf("native core: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	why := map[string]string{}
	for _, s := range client.Engines() {
		why[s.Tag] = s.Why
	}
	check := func(prefix string) {
		for _, c := range cases {
			tag, _ := c.out["tag"].(string)
			missing := why[tag] != "" || notNative[c.name]
			if c.skip == "" && missing != notNative[c.name] {
				t.Errorf("%s cannot be used: %s", c.name, why[tag])
				continue
			}
			if missing {
				continue
			}
			e.checkCase(t, prefix+c.name, c, ports[c.name])
		}
	}
	check("")
	if err := client.Renew(raw); err != nil { // all connections to servers are opened anew
		t.Fatalf("renew: %v", err)
	}
	check("after-renew/")
}

// oldOnly are the cases the engine of our own cannot take yet.
var oldOnly = map[string]bool{"singbox/wireguard": true, "singbox/openvpn": true, "singbox/naive": featureNaive, "clash/openvpn": true}

func e2eProtocols(t *testing.T, oldEngines, native_ bool) {
	if testing.Short() {
		t.Skip("e2e")
	}
	e := newEnv(t)
	port := map[string]int{}
	for _, k := range []string{"vless", "vless-reality", "vmess", "trojan", "ss", "hy2", "hy1", "tuic", "anytls", "socks", "http",
		"snell", "wg", "ovpn", "naive", "x-xhttp", "x-xhttp-reality", "x-ws", "x-grpc", "socks-dnstt"} {
		port[k] = freePort(t)
	}
	port["hy2"], port["hy1"], port["tuic"], port["wg"], port["ovpn"] = freeUDPPort(t), freeUDPPort(t), freeUDPPort(t), freeUDPPort(t), freeUDPPort(t)

	in := func(typ, tag string, extra obj) obj {
		o := obj{"type": typ, "tag": tag, "listen": "127.0.0.1", "listen_port": port[tag]}
		for k, v := range extra {
			o[k] = v
		}
		return o
	}
	server := obj{
		"log": obj{"level": "error"},
		"inbounds": []any{
			in("vless", "vless", obj{"users": []any{obj{"uuid": e2eUUID}}}),
			in("vless", "vless-reality", obj{"users": []any{obj{"uuid": e2eUUID, "flow": "xtls-rprx-vision"}},
				"tls": obj{"enabled": true, "server_name": "test.local", "reality": obj{"enabled": true,
					"handshake": obj{"server": "127.0.0.1", "server_port": e.tlsTargetPort}, "private_key": e.realityPriv, "short_id": []string{"ab"}}}}),
			in("vmess", "vmess", obj{"users": []any{obj{"uuid": e2eUUID}}}),
			in("trojan", "trojan", obj{"users": []any{obj{"password": e2ePass}}, "tls": e.serverTLS()}),
			in("shadowsocks", "ss", obj{"method": "2022-blake3-aes-128-gcm", "password": e2eSS128}),
			in("hysteria2", "hy2", obj{"users": []any{obj{"password": e2ePass}}, "tls": e.serverTLS("h3")}),
			in("hysteria", "hy1", obj{"users": []any{obj{"auth_str": e2ePass}}, "up_mbps": 500, "down_mbps": 500, "tls": e.serverTLS("hysteria")}),
			in("tuic", "tuic", obj{"users": []any{obj{"uuid": e2eUUID, "password": e2ePass}}, "congestion_control": "bbr", "tls": e.serverTLS("h3")}),
			in("anytls", "anytls", obj{"users": []any{obj{"name": "u", "password": e2ePass}}, "tls": e.serverTLS()}),
			in("socks", "socks", nil),
			in("http", "http", nil),
			in("snell", "snell", obj{"version": 5, "psk": e2ePass}),
			in("socks", "socks-dnstt", nil),
		},
		"endpoints": []any{
			obj{"type": "wireguard", "tag": "wg-srv", "system": false, "address": []string{"10.77.0.1/32"}, "private_key": e.wgSrvPriv,
				"listen_port": port["wg"], "peers": []any{obj{"public_key": e.wgCliPub, "allowed_ips": []string{"10.77.0.2/32"}}}},
		},
		"outbounds": []any{obj{"type": "direct", "tag": "direct"}},
	}
	if hasType("endpoint", C.TypeOpenVPNServer) {
		server["endpoints"] = append(server["endpoints"].([]any), obj{"type": "openvpn-server", "tag": "ovpn-srv", "listen": "127.0.0.1",
			"listen_port": port["ovpn"], "network": "udp", "address": []string{"10.78.0.1/24"}, "topology": "subnet",
			"users": []any{obj{"username": "u", "password": e2ePass}},
			"tls":   obj{"certificate_path": e.certPath, "key_path": e.keyPath, "verify_client_certificate": "none"}})
	}
	server["inbounds"] = append(server["inbounds"].([]any), in("naive", "naive", obj{"users": []any{obj{"username": "u", "password": e2ePass}}, "tls": e.serverTLS()}))
	startCore(t, server)
	naiveTLS := clientTLS()
	if featureNaive { // the network code of Chrome checks the certificate always
		naiveTLS = obj{"enabled": true, "certificate_path": e.certPath}
	}

	// Xray server: transports that only Xray serves
	xin := func(tag, proto string, settings, stream obj) obj {
		return obj{"tag": tag, "listen": "127.0.0.1", "port": port[tag], "protocol": proto, "settings": settings, "streamSettings": stream}
	}
	vlessClients := obj{"clients": []any{obj{"id": e2eUUID}}, "decryption": "none"}
	startXrayServer(t, obj{
		"log": obj{"loglevel": os.Getenv("E2E_XRAY_LOG")},
		"inbounds": []any{
			xin("x-xhttp", "vless", vlessClients, obj{"network": "xhttp", "xhttpSettings": obj{"path": "/x"}}),
			xin("x-xhttp-reality", "vless", vlessClients, obj{"network": "xhttp", "xhttpSettings": obj{"path": "/xr"}, "security": "reality",
				"realitySettings": obj{"dest": fmt.Sprintf("127.0.0.1:%d", e.tlsTargetPort), "serverNames": []string{"test.local"},
					"privateKey": e.realityPriv, "shortIds": []string{"ab"}}}),
			xin("x-ws", "vmess", obj{"clients": []any{obj{"id": e2eUUID}}}, obj{"network": "ws", "wsSettings": obj{"path": "/ws"}}),
			xin("x-grpc", "trojan", obj{"clients": []any{obj{"password": e2ePass}}}, obj{"network": "grpc", "grpcSettings": obj{"serviceName": "g"},
				"security": "tls", "tlsSettings": obj{"certificates": []any{obj{"certificateFile": e.certPath, "keyFile": e.keyPath, "oneTimeLoading": true}}}}),
		},
		"outbounds": []any{obj{"protocol": "freedom", "settings": obj{"firewall": []any{obj{"action": "allow"}}}}},
	})

	sb := func(typ, tag string, extra obj) obj {
		o := obj{"type": typ, "server": "127.0.0.1", "server_port": port[tag]}
		for k, v := range extra {
			o[k] = v
		}
		return o
	}
	xray := func(proto string, settings, stream obj) obj {
		x := obj{"protocol": proto, "settings": settings}
		if stream != nil {
			x["streamSettings"] = stream
		}
		return obj{"type": "xray", "outbounds": []any{x}}
	}
	clash := func(typ, tag string, extra obj) obj {
		p := obj{"name": "p", "type": typ, "server": "127.0.0.1", "port": port[tag]}
		for k, v := range extra {
			p[k] = v
		}
		return obj{"type": "clash", "proxy": p}
	}
	xTLS := obj{"serverName": "test.local", "allowInsecure": true} // removed in new Xray: the core pins the certificate instead
	cases := []e2eCase{
		// sing-box
		{name: "singbox/vless", out: sb("vless", "vless", obj{"uuid": e2eUUID}), udp: true},
		{name: "singbox/vless-reality-vision", out: sb("vless", "vless-reality", obj{"uuid": e2eUUID, "flow": "xtls-rprx-vision",
			"tls": obj{"enabled": true, "server_name": "test.local", "utls": obj{"enabled": true, "fingerprint": "chrome"},
				"reality": obj{"enabled": true, "public_key": e.realityPub, "short_id": "ab"}}}), udp: true},
		{name: "singbox/vmess", out: sb("vmess", "vmess", obj{"uuid": e2eUUID, "security": "auto"}), udp: true},
		{name: "singbox/trojan", out: sb("trojan", "trojan", obj{"password": e2ePass, "tls": clientTLS()}), udp: true},
		{name: "singbox/shadowsocks-2022", out: sb("shadowsocks", "ss", obj{"method": "2022-blake3-aes-128-gcm", "password": e2eSS128}), udp: true},
		{name: "singbox/hysteria2", out: sb("hysteria2", "hy2", obj{"password": e2ePass, "tls": clientTLS("h3")}), udp: true},
		{name: "singbox/hysteria", out: sb("hysteria", "hy1", obj{"auth_str": e2ePass, "up_mbps": 500, "down_mbps": 500, "tls": clientTLS("hysteria")}), udp: true},
		{name: "singbox/tuic", out: sb("tuic", "tuic", obj{"uuid": e2eUUID, "password": e2ePass, "congestion_control": "bbr", "tls": clientTLS("h3")}), udp: true},
		{name: "singbox/anytls", out: sb("anytls", "anytls", obj{"password": e2ePass, "tls": clientTLS()})},
		{name: "singbox/socks5", out: sb("socks", "socks", nil), udp: true},
		{name: "singbox/http", out: sb("http", "http", nil)},
		{name: "singbox/snell-v4", out: sb("snell", "snell", obj{"version": 4, "psk": e2ePass})},
		{name: "singbox/wireguard", endpoint: true, out: obj{"type": "wireguard", "system": false, "address": []string{"10.77.0.2/32"},
			"private_key": e.wgCliPriv, "peers": []any{obj{"address": "127.0.0.1", "port": port["wg"], "public_key": e.wgSrvPub, "allowed_ips": []string{"0.0.0.0/0"}}}}, udp: true},
		{name: "singbox/openvpn", endpoint: true, out: obj{"type": "openvpn-client", "server": "127.0.0.1", "server_port": port["ovpn"], "network": "udp",
			"username": "u", "password": e2ePass, "tls": obj{"certificate_path": e.certPath, "server_name": "test.local"}}, udp: true},
		{name: "singbox/naive", out: sb("naive", "naive", obj{"username": "u", "password": e2ePass, "tls": naiveTLS})},

		// Xray inside the core
		{name: "xray/vless-tcp", out: xray("vless", obj{"address": "127.0.0.1", "port": port["vless"], "id": e2eUUID, "encryption": "none"}, nil), udp: true},
		{name: "xray/vless-legacy-vnext", out: xray("vless", obj{"vnext": []any{obj{"address": "127.0.0.1", "port": port["vless"],
			"users": []any{obj{"id": e2eUUID, "encryption": "none"}}}}}, nil)},
		{name: "xray/vless-reality-vision", out: xray("vless", obj{"address": "127.0.0.1", "port": port["vless-reality"], "id": e2eUUID, "encryption": "none", "flow": "xtls-rprx-vision"},
			obj{"network": "tcp", "security": "reality", "realitySettings": obj{"serverName": "test.local", "publicKey": e.realityPub, "shortId": "ab", "fingerprint": "chrome"}}), udp: true},
		{name: "xray/vless-xhttp", out: xray("vless", obj{"address": "127.0.0.1", "port": port["x-xhttp"], "id": e2eUUID, "encryption": "none"},
			obj{"network": "xhttp", "xhttpSettings": obj{"path": "/x"}})},
		{name: "xray/vless-xhttp-reality", out: xray("vless", obj{"address": "127.0.0.1", "port": port["x-xhttp-reality"], "id": e2eUUID, "encryption": "none"},
			obj{"network": "xhttp", "xhttpSettings": obj{"path": "/xr"}, "security": "reality",
				"realitySettings": obj{"serverName": "test.local", "publicKey": e.realityPub, "shortId": "ab", "fingerprint": "chrome"}})},
		{name: "xray/vmess-ws", out: xray("vmess", obj{"address": "127.0.0.1", "port": port["x-ws"], "id": e2eUUID, "security": "auto"},
			obj{"network": "ws", "wsSettings": obj{"path": "/ws"}})},
		{name: "xray/trojan-grpc-tls", out: xray("trojan", obj{"address": "127.0.0.1", "port": port["x-grpc"], "password": e2ePass},
			obj{"network": "grpc", "grpcSettings": obj{"serviceName": "g"}, "security": "tls", "tlsSettings": xTLS})},
		{name: "xray/shadowsocks-2022", out: xray("shadowsocks", obj{"address": "127.0.0.1", "port": port["ss"], "method": "2022-blake3-aes-128-gcm", "password": e2eSS128}, nil), udp: true},
		{name: "xray/trojan-tls", out: xray("trojan", obj{"address": "127.0.0.1", "port": port["trojan"], "password": e2ePass}, obj{"network": "tcp", "security": "tls", "tlsSettings": xTLS})},
		{name: "xray/vless-balancer", out: obj{"type": "xray",
			"outbounds": []any{
				obj{"tag": "a", "protocol": "vless", "settings": obj{"address": "127.0.0.1", "port": port["vless"], "id": e2eUUID, "encryption": "none"}},
				obj{"tag": "b", "protocol": "vless", "settings": obj{"address": "127.0.0.1", "port": port["x-xhttp"], "id": e2eUUID, "encryption": "none"},
					"streamSettings": obj{"network": "xhttp", "xhttpSettings": obj{"path": "/x"}}},
			},
			"balancer": obj{"selector": []string{"a", "b"}, "strategy": obj{"type": "random"}}}},

		// mihomo inside the core
		{name: "clash/ss-2022", out: clash("ss", "ss", obj{"cipher": "2022-blake3-aes-128-gcm", "password": e2eSS128, "udp": true}), udp: true},
		{name: "clash/vless", out: clash("vless", "vless", obj{"uuid": e2eUUID, "udp": true}), udp: true},
		{name: "clash/vless-reality-vision", out: clash("vless", "vless-reality", obj{"uuid": e2eUUID, "flow": "xtls-rprx-vision", "tls": true, "servername": "test.local",
			"client-fingerprint": "chrome", "reality-opts": obj{"public-key": e.realityPub, "short-id": "ab"}, "udp": true}), udp: true},
		{name: "clash/vmess", out: clash("vmess", "vmess", obj{"uuid": e2eUUID, "alterId": 0, "cipher": "auto", "udp": true}), udp: true},
		{name: "clash/vmess-ws", out: clash("vmess", "x-ws", obj{"uuid": e2eUUID, "alterId": 0, "cipher": "auto", "network": "ws", "ws-opts": obj{"path": "/ws"}})},
		{name: "clash/trojan", out: clash("trojan", "trojan", obj{"password": e2ePass, "sni": "test.local", "skip-cert-verify": true, "udp": true}), udp: true},
		{name: "clash/trojan-grpc", out: clash("trojan", "x-grpc", obj{"password": e2ePass, "sni": "test.local", "skip-cert-verify": true,
			"network": "grpc", "grpc-opts": obj{"grpc-service-name": "g"}})},
		{name: "clash/hysteria2", out: clash("hysteria2", "hy2", obj{"password": e2ePass, "sni": "test.local", "skip-cert-verify": true, "alpn": []string{"h3"}}), udp: true},
		{name: "clash/hysteria", out: clash("hysteria", "hy1", obj{"auth-str": e2ePass, "up": "500 Mbps", "down": "500 Mbps", "sni": "test.local", "skip-cert-verify": true,
			"alpn": []string{"hysteria"}, "protocol": "udp"}), udp: true},
		{name: "clash/tuic", out: clash("tuic", "tuic", obj{"uuid": e2eUUID, "password": e2ePass, "sni": "test.local", "skip-cert-verify": true, "alpn": []string{"h3"},
			"congestion-controller": "bbr", "udp": true}), udp: true},
		{name: "clash/anytls", out: clash("anytls", "anytls", obj{"password": e2ePass, "sni": "test.local", "skip-cert-verify": true})},
		{name: "clash/socks5", out: clash("socks5", "socks", obj{"udp": true}), udp: true},
		{name: "clash/http", out: clash("http", "http", nil)},
		{name: "clash/snell-v5", out: clash("snell", "snell", obj{"psk": e2ePass, "version": 5})},
		{name: "clash/wireguard", out: obj{"type": "clash", "proxy": obj{"name": "p", "type": "wireguard", "server": "127.0.0.1", "port": port["wg"],
			"ip": "10.77.0.2", "private-key": e.wgCliPriv, "public-key": e.wgSrvPub, "allowed-ips": []string{"0.0.0.0/0"}, "udp": true}}, udp: true},
		{name: "clash/openvpn", out: clash("openvpn", "ovpn", obj{"proto": "udp", "ca": e.certPEM, "username": "u", "password": e2ePass, "udp": true})},
	}

	// DNS tunnel: dnstt-server forwards every stream to a SOCKS5 inbound of the server core.
	// Two resolvers: plain UDP straight to dnstt-server, and DoH through a local DoH relay.
	if p, pub, skip := dnsttServer(t, "t.example.com", port["socks-dnstt"]); skip == "" {
		doh := dohRelay(t, e, p)
		cases = append(cases,
			e2eCase{name: "dnstt/udp-resolver+socks5", small: true,
				extra: []obj{{"type": "dnstt", "tag": "dns-tunnel-udp", "domain": "t.example.com", "public_key": pub, "resolver": fmt.Sprintf("udp://127.0.0.1:%d", p)}},
				out:   obj{"type": "socks", "server": "127.0.0.1", "server_port": 1, "detour": "dns-tunnel-udp"}},
			e2eCase{name: "dnstt/doh-resolver+socks5", small: true,
				extra: []obj{{"type": "dnstt", "tag": "dns-tunnel-doh", "domain": "t.example.com", "public_key": pub, "resolver": doh, "tls_insecure": true}},
				out:   obj{"type": "socks", "server": "127.0.0.1", "server_port": 1, "detour": "dns-tunnel-doh"}})
	} else {
		cases = append(cases, e2eCase{name: "dnstt", skip: skip})
	}

	// client core: one mixed inbound per case
	var inbounds, outbounds, endpoints, rules []any
	ports := map[string]int{}
	for i := range cases {
		c := &cases[i]
		typ, _ := c.out["type"].(string)
		switch {
		case c.skip != "":
			continue
		case typ == C.TypeNaive && !featureNaive && oldEngines:
			c.skip = "the old naive is not in this build (Windows build embeds it)"
			continue
		case typ == C.TypeOpenVPNClient && !hasType("endpoint", C.TypeOpenVPNClient):
			c.skip = "openvpn is not in this build"
			continue
		case e.l3Target(c.name) == "":
			c.skip = "no non-loopback address for L3 tunnels"
			continue
		}
		tag := fmt.Sprintf("o%d", i)
		c.out["tag"] = tag
		if c.endpoint {
			endpoints = append(endpoints, c.out)
		} else {
			outbounds = append(outbounds, c.out)
		}
		for _, x := range c.extra {
			outbounds = append(outbounds, x)
		}
		ports[c.name] = freePort(t)
		inbounds = append(inbounds, obj{"type": "mixed", "tag": "in-" + tag, "listen": "127.0.0.1", "listen_port": ports[c.name]})
		rules = append(rules, obj{"inbound": []string{"in-" + tag}, "outbound": tag})
	}
	outbounds = append(outbounds, obj{"type": "direct", "tag": "direct"})
	config := func(resolver obj) obj {
		return obj{
			"log":       obj{"level": os.Getenv("E2E_CLIENT_LOG")},
			"dns":       obj{"servers": []any{resolver}},
			"inbounds":  inbounds,
			"outbounds": outbounds,
			"endpoints": endpoints,
			"route":     obj{"rules": rules, "final": "direct", "default_domain_resolver": "loc"},
		}
	}
	if native_ {
		e.checkNative(t, cases, ports, config(obj{"type": "local", "tag": "loc"}))
		return
	}
	client := startCoreOn(t, config(obj{"type": "local", "tag": "loc"}), oldEngines)
	engines := func() {
		t.Helper()
		on := map[string]ServerEngine{}
		for _, s := range client.Engines() {
			on[s.Tag] = s
		}
		for _, c := range cases {
			tag, _ := c.out["tag"].(string)
			if s, ok := on[tag]; ok && (s.Engine == "uniconnect") != (!oldEngines && !oldOnly[c.name]) {
				t.Errorf("%s runs on %s (%s)", c.name, s.Engine, s.Why)
			}
		}
	}
	engines()
	check := func(prefix string) {
		for _, c := range cases {
			e.checkCase(t, prefix+c.name, c, ports[c.name])
		}
	}
	check("")

	// Reload: the resolver changes, so every outbound that leans on it is built anew next to the running one.
	before := map[string]any{}
	for _, c := range cases {
		if tag, _ := c.out["tag"].(string); tag != "" {
			before[tag], _ = client.Outbound(tag)
		}
	}
	raw, _ := json.Marshal(config(obj{"type": "local", "tag": "loc", "prefer_go": true}))
	if err := client.Reload(raw); err != nil {
		t.Fatalf("reload: %v", err)
	}
	for tag, was := range before {
		if now, _ := client.Outbound(tag); now == nil || any(now) == was {
			t.Errorf("%s was not rebuilt", tag)
		}
	}
	engines()
	check("after-reload/")
}

func (e *e2eEnv) checkCase(t *testing.T, name string, c e2eCase, port int) {
	t.Run(name, func(t *testing.T) {
		if c.skip != "" {
			t.Skip(c.skip)
		}
		target := e.l3Target(c.name)
		path, want := "/body", e.body
		if c.small {
			path, want = "/small", e.small
		}
		link, attempts := fmt.Sprintf("http://%s:%d%s", target, e.httpPort, path), 2
		if strings.Contains(c.name, "openvpn") { // after a reload its handshake takes a few seconds, more on Windows
			attempts = 10
		}
		start := time.Now()
		got, err := httpVia(port, link, attempts)
		if d := time.Since(start); d > time.Second {
			t.Logf("connected in %s", d.Round(100*time.Millisecond))
		}
		if err != nil {
			t.Fatalf("tcp: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("tcp: body mismatch: %d bytes, want %d", len(got), len(want))
		}
		if c.udp {
			if err := udpEcho(port, fmt.Sprintf("%s:%d", target, e.udpPort)); err != nil {
				t.Fatalf("udp: %v", err)
			}
		}
	})
}

// dohRelay is a minimal DNS-over-HTTPS server that forwards every query to a UDP DNS server.
func dohRelay(t *testing.T, e *e2eEnv, udpPort int) string {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(e.certPath, e.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, err := io.ReadAll(io.LimitReader(r.Body, 65535))
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		c, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", udpPort))
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write(q); err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		if err != nil {
			http.Error(w, err.Error(), 504)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buf[:n])
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return fmt.Sprintf("https://%s/dns-query", ln.Addr())
}

func httpVia(proxyPort int, url string, attempts int) ([]byte, error) {
	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort), nil, proxy.Direct)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		DialContext:       d.(proxy.ContextDialer).DialContext,
		DisableKeepAlives: true,
	}
	cl := &http.Client{Transport: tr, Timeout: 20 * time.Second}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ { // L3 tunnels need a moment for the handshake
		resp, err := cl.Get(url)
		if err == nil {
			defer resp.Body.Close()
			return io.ReadAll(resp.Body)
		}
		lastErr = err
		time.Sleep(time.Second)
	}
	return nil, lastErr
}

// udpEcho sends datagrams through SOCKS5 UDP ASSOCIATE and waits for the echo.
func udpEcho(proxyPort int, target string) error {
	payload := make([]byte, 600)
	_, _ = rand.Read(payload)
	return udpAsk(proxyPort, target, payload, func(answer []byte) bool { return bytes.Equal(answer, payload) })
}

func udpAsk(proxyPort int, target string, payload []byte, good func([]byte) bool) error {
	ctl, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort), 5*time.Second)
	if err != nil {
		return err
	}
	defer ctl.Close()
	_ = ctl.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := ctl.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	buf := make([]byte, 512)
	if _, err := io.ReadFull(ctl, buf[:2]); err != nil || buf[1] != 0 {
		return fmt.Errorf("socks auth: %v", err)
	}
	if _, err := ctl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}
	if _, err := io.ReadFull(ctl, buf[:4]); err != nil || buf[1] != 0 {
		return fmt.Errorf("udp associate refused: %v %v", err, buf[:4])
	}
	var relay *net.UDPAddr
	switch buf[3] {
	case 1:
		if _, err := io.ReadFull(ctl, buf[:6]); err != nil {
			return err
		}
		relay = &net.UDPAddr{IP: net.IP(append([]byte{}, buf[:4]...)), Port: int(binary.BigEndian.Uint16(buf[4:6]))}
	case 4:
		if _, err := io.ReadFull(ctl, buf[:18]); err != nil {
			return err
		}
		relay = &net.UDPAddr{IP: net.IP(append([]byte{}, buf[:16]...)), Port: int(binary.BigEndian.Uint16(buf[16:18]))}
	default:
		return errors.New("unexpected relay address type")
	}
	if relay.IP.IsUnspecified() {
		relay.IP = net.IPv4(127, 0, 0, 1)
	}
	uc, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		return err
	}
	defer uc.Close()
	host, portStr, _ := net.SplitHostPort(target)
	ip := net.ParseIP(host).To4()
	var p int
	fmt.Sscanf(portStr, "%d", &p)
	pkt := append([]byte{0, 0, 0, 1}, ip...)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(p))
	pkt = append(pkt, payload...)
	deadline := time.Now().Add(15 * time.Second)
	resp := make([]byte, 2048)
	for time.Now().Before(deadline) {
		if _, err := uc.Write(pkt); err != nil {
			return err
		}
		_ = uc.SetReadDeadline(time.Now().Add(time.Second))
		n, err := uc.Read(resp)
		if err != nil {
			continue
		}
		if n >= 10 && good(resp[10:n]) {
			return nil
		}
	}
	return errors.New("no echo")
}
