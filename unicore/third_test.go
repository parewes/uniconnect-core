package unicore

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	mihomo "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
	"golang.org/x/crypto/ssh"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/config"
	"github.com/parewes/uniconnect-core/v2/uni/importer"
)

// relay is what stands behind the servers of mihomo in the tests: everything goes where it is asked to.
type relay struct{}

func (relay) NatTable() mihomo.NatTable { return nil }

func (relay) HandleTCPConn(c net.Conn, m *mihomo.Metadata) {
	defer c.Close()
	to, err := net.Dial("tcp", m.RemoteAddress())
	if err != nil {
		return
	}
	defer to.Close()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(to, c)
		_ = to.(*net.TCPConn).CloseWrite()
		close(done)
	}()
	_, _ = io.Copy(c, to)
	if w, ok := c.(interface{ CloseWrite() error }); ok && w.CloseWrite() == nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}

func (relay) HandleUDPPacket(p mihomo.UDPPacket, m *mihomo.Metadata) {
	to, err := net.Dial("udp", m.RemoteAddress())
	if err != nil {
		p.Drop()
		return
	}
	_, _ = to.Write(p.Data())
	go func() {
		defer to.Close()
		defer p.Drop()
		_ = to.SetReadDeadline(time.Now().Add(3 * time.Second))
		b := make([]byte, 65535)
		if n, err := to.Read(b); err == nil {
			_, _ = p.WriteBack(b[:n], to.RemoteAddr())
		}
	}()
}

// sshServer forwards connections, as sshd does.
func sshServer(t *testing.T, user, password string, key ssh.PublicKey) (port int, hostKey string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if m.User() == user && string(p) == password {
				return nil, nil
			}
			return nil, fmt.Errorf("wrong password")
		},
		PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if m.User() == user && string(k.Marshal()) == string(key.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("wrong key")
		},
	}
	cfg.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, channels, requests, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(requests)
				for n := range channels {
					var to struct {
						Host   string
						Port   uint32
						Origin string
						From   uint32
					}
					if n.ChannelType() != "direct-tcpip" || ssh.Unmarshal(n.ExtraData(), &to) != nil {
						_ = n.Reject(ssh.UnknownChannelType, "")
						continue
					}
					x, err := net.Dial("tcp", net.JoinHostPort(to.Host, strconv.Itoa(int(to.Port))))
					if err != nil {
						_ = n.Reject(ssh.ConnectionFailed, err.Error())
						continue
					}
					ch, more, err := n.Accept()
					if err != nil {
						continue
					}
					go ssh.DiscardRequests(more)
					go func() { _, _ = io.Copy(x, ch); _ = x.(*net.TCPConn).CloseWrite() }()
					go func() { _, _ = io.Copy(ch, x); _ = ch.CloseWrite(); _ = ch.Close(); _ = x.Close() }()
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, string(ssh.MarshalAuthorizedKey(host.PublicKey()))
}

// quietSite is a site for ShadowTLS and restls to borrow. Without session tickets: see uni/stream/shadowtls.go.
func quietSite(t *testing.T, e *e2eEnv, most uint16) int {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(e.certPath, e.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}, MaxVersion: most, SessionTicketsDisabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c); _ = c.Close() }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

type thirdCase struct {
	name string
	from obj // an outbound of sing-box, with the type "clash" for those of mihomo
	more []obj
	link string // or a link
	udp  bool
	half bool // one side may end while the other goes on
	bad  bool // the server must not let it in
	via  uni.Dialer
	// again: it also has to come back after the network has broken everything that was open
	again bool
	// inner: a page over TLS as well
	inner bool
}

// TestThirdStage checks the less common protocols against servers of others. What the client gets has come through the
// importer, as in the program; a warning of the importer is a failure.
func TestThirdStage(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e")
	}
	e := newEnv(t)
	port := map[string]int{}
	tcp := func(name string) int {
		if port[name] == 0 {
			port[name] = freePort(t)
		}
		return port[name]
	}
	udp := func(name string) int {
		if port[name] == 0 {
			port[name] = freeUDPPort(t)
		}
		return port[name]
	}
	key, err := os.ReadFile(e.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	site13, site12 := quietSite(t, e, tls.VersionTLS13), quietSite(t, e, tls.VersionTLS12)
	const long = "a-long-enough-psk"
	const script = "1000?100<1,500~100,350~100,600~100,400~200"

	// ---------- sing-box ----------
	in := func(typ, tag string, at int, extra obj) obj {
		o := obj{"type": typ, "tag": tag, "listen": "127.0.0.1", "listen_port": at}
		for k, v := range extra {
			o[k] = v
		}
		return o
	}
	site := func(p int) obj { return obj{"server": "127.0.0.1", "server_port": p} }
	naiveUsers := []any{obj{"username": "u", "password": e2ePass}}
	startCore(t, obj{
		"log": obj{"level": "error"},
		"inbounds": []any{
			in("snell", "snell5", tcp("snell5"), obj{"version": 5, "psk": long}),
			in("snell", "snell5-http", tcp("snell5-http"), obj{"version": 5, "psk": long, "obfs_mode": "http"}),
			in("snell", "snell5-tls", tcp("snell5-tls"), obj{"version": 5, "psk": long, "obfs_mode": "tls"}),
			in("snell", "snell6", tcp("snell6"), obj{"version": 6, "psk": long}),
			in("naive", "naive", tcp("naive"), obj{"network": "tcp", "users": naiveUsers, "tls": e.serverTLS()}),
			in("naive", "naive-quic", udp("naive-quic"), obj{"network": "udp", "users": naiveUsers, "tls": e.serverTLS()}),
			in("hysteria", "hy1", udp("hy1"), obj{"users": []any{obj{"auth_str": e2ePass}}, "up_mbps": 500, "down_mbps": 500, "tls": e.serverTLS("hysteria")}),
			in("hysteria", "hy1-obfs", udp("hy1-obfs"), obj{"users": []any{obj{"auth_str": e2ePass}}, "obfs": "o", "up_mbps": 500, "down_mbps": 500, "tls": e.serverTLS("hysteria")}),
			in("shadowsocks", "ss", tcp("ss"), obj{"method": "2022-blake3-aes-128-gcm", "password": e2eSS128}),
			in("shadowtls", "stls1", tcp("stls1"), obj{"version": 1, "handshake": site(site12), "detour": "ss"}),
			in("shadowtls", "stls2", tcp("stls2"), obj{"version": 2, "password": "s", "handshake": site(site13), "detour": "ss"}),
			in("shadowtls", "stls3", tcp("stls3"), obj{"version": 3, "users": []any{obj{"name": "u", "password": "s"}}, "strict_mode": true, "handshake": site(site13), "detour": "ss"}),
		},
		"outbounds": []any{obj{"type": "direct", "tag": "direct"}},
	})

	// ---------- mihomo ----------
	base := func(name string, at int) inbound.BaseOption {
		return inbound.BaseOption{NameStr: name, Listen: "127.0.0.1", Port: strconv.Itoa(at)}
	}
	listen := func(l mihomo.InboundListener, err error) {
		t.Helper()
		if err == nil {
			err = l.Listen(relay{})
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
	}
	for _, v := range []int{1, 2, 3, 4} {
		name := fmt.Sprintf("m-snell%d", v)
		l, err := inbound.NewSnell(&inbound.SnellOption{BaseOption: base(name, tcp(name)), Psk: long, Version: v, UDP: v > 2})
		listen(l, err)
	}
	for _, mode := range []string{"default", "unshaped", "unsafe-raw"} {
		name := "m-snell6-" + mode
		l, err := inbound.NewSnell(&inbound.SnellOption{BaseOption: base(name, tcp(name)), Psk: long, Version: 6, Mode: mode, UDP: true})
		listen(l, err)
	}
	borrow := inbound.ShadowTLSHandshakeOptions{Dest: fmt.Sprintf("127.0.0.1:%d", site13)}
	for name, o := range map[string]inbound.ShadowSocksOption{
		"m-ss-http":   {SimpleObfs: inbound.SimpleObfs{Enable: true, Mode: "http"}},
		"m-ss-tls":    {SimpleObfs: inbound.SimpleObfs{Enable: true, Mode: "tls"}},
		"m-ss-stls2":  {ShadowTLS: inbound.ShadowTLS{Enable: true, Version: 2, Password: "s", Handshake: borrow}},
		"m-ss-stls3":  {ShadowTLS: inbound.ShadowTLS{Enable: true, Version: 3, Users: []inbound.ShadowTLSUser{{Name: "u", Password: "s"}}, Handshake: borrow}},
		"m-ss-rest":   {ResTLS: inbound.ResTLS{Enable: true, Password: "s", Dest: fmt.Sprintf("127.0.0.1:%d", site13)}},
		"m-ss-rest12": {ResTLS: inbound.ResTLS{Enable: true, Password: "s", Dest: fmt.Sprintf("127.0.0.1:%d", site12), RestlsScript: script}},
	} {
		o.BaseOption, o.Cipher, o.Password, o.UDP = base(name, tcp(name)), "aes-256-gcm", e2ePass, true
		l, err := inbound.NewShadowSocks(&o)
		listen(l, err)
	}
	for transport, at := range map[string]int{"TCP": tcp("m-mieru-tcp"), "UDP": udp("m-mieru-udp")} {
		l, err := inbound.NewMieru(&inbound.MieruOption{BaseOption: base("m-mieru-"+transport, at), Transport: transport, Users: map[string]string{"u": e2ePass}})
		listen(l, err)
	}
	packed := false
	for name, o := range map[string]inbound.SudokuOption{
		"m-sudoku":        {},
		"m-sudoku-ascii":  {TableType: "prefer_ascii", AEADMethod: "aes-128-gcm", DisableHTTPMask: true},
		"m-sudoku-packed": {EnablePureDownlink: &packed, TableType: "up_ascii_down_entropy", PathRoot: "root"},
		"m-sudoku-custom": {CustomTables: []string{"xpxvvpvv", "vxpvxvvp"}},
	} {
		o.BaseOption, o.Key = base(name, tcp(name)), "a key"
		l, err := inbound.NewSudoku(&o)
		listen(l, err)
	}
	trust, err := inbound.NewTrustTunnel(&inbound.TrustTunnelOption{BaseOption: base("m-trust", tcp("m-trust")), Users: inbound.AuthUsers{{Username: "u", Password: e2ePass}},
		Certificate: e.certPEM, PrivateKey: string(key), Network: []string{"tcp", "udp"}})
	listen(trust, err)

	// ---------- SSH ----------
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("phrase"))
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(block))
	sshPort, hostKey := sshServer(t, "u", e2ePass, sshPub)
	_, otherKey := sshServer(t, "u", e2ePass, sshPub)

	// ---------- clients ----------
	sb := func(typ string, at int, extra obj) obj {
		o := obj{"type": typ, "tag": "x", "server": "127.0.0.1", "server_port": at}
		for k, v := range extra {
			o[k] = v
		}
		return o
	}
	clash := func(typ string, at int, extra obj) obj {
		p := obj{"name": "p", "type": typ, "server": "127.0.0.1", "port": at, "udp": true}
		for k, v := range extra {
			p[k] = v
		}
		return obj{"type": "clash", "tag": "x", "proxy": p}
	}
	utls := func(alpn ...string) obj {
		o := clientTLS(alpn...)
		o["utls"] = obj{"enabled": true, "fingerprint": "chrome"}
		return o
	}
	through := func(at int, version int, tls obj) (obj, []obj) {
		return obj{"type": "shadowsocks", "tag": "x", "server": "127.0.0.1", "server_port": 1, "method": "2022-blake3-aes-128-gcm", "password": e2eSS128, "detour": "front"},
			[]obj{{"type": "shadowtls", "tag": "front", "server": "127.0.0.1", "server_port": at, "version": version, "password": "s", "tls": tls}}
	}
	var cases []thirdCase
	add := func(c thirdCase) { cases = append(cases, c) }

	add(thirdCase{name: "ssh password", again: true, from: sb("ssh", sshPort, obj{"user": "u", "password": e2ePass, "host_key": hostKey}), half: true})
	add(thirdCase{name: "ssh key", from: sb("ssh", sshPort, obj{"user": "u", "private_key": pemKey, "private_key_passphrase": "phrase"})})
	add(thirdCase{name: "ssh clash", from: clash("ssh", sshPort, obj{"username": "u", "password": e2ePass, "host-key": []string{hostKey}})})
	add(thirdCase{name: "ssh another host key", from: sb("ssh", sshPort, obj{"user": "u", "password": e2ePass, "host_key": otherKey}), bad: true})
	add(thirdCase{name: "ssh wrong password", from: sb("ssh", sshPort, obj{"user": "u", "password": "no"}), bad: true})

	add(thirdCase{name: "snell 4 sing-box", from: sb("snell", tcp("snell5"), obj{"version": 4, "psk": long}), udp: true})
	add(thirdCase{name: "snell 4 sing-box reuse", again: true, from: sb("snell", tcp("snell5"), obj{"version": 4, "psk": long, "reuse": true}), udp: true})
	add(thirdCase{name: "snell 4 sing-box http", from: sb("snell", tcp("snell5-http"), obj{"version": 4, "psk": long, "obfs_mode": "http"})})
	add(thirdCase{name: "snell 4 sing-box tls", from: sb("snell", tcp("snell5-tls"), obj{"version": 4, "psk": long, "obfs_mode": "tls", "obfs_host": "example.com"})})
	add(thirdCase{name: "snell 6 sing-box", from: sb("snell", tcp("snell6"), obj{"version": 6, "psk": long}), udp: true})
	add(thirdCase{name: "snell 6 sing-box reuse", again: true, from: sb("snell", tcp("snell6"), obj{"version": 6, "psk": long, "reuse": true}), udp: true})
	for _, v := range []int{1, 2, 3, 4} {
		add(thirdCase{name: fmt.Sprintf("snell %d mihomo", v), from: clash("snell", tcp(fmt.Sprintf("m-snell%d", v)), obj{"psk": long, "version": v}), udp: v > 2})
	}
	for _, mode := range []string{"default", "unshaped", "unsafe-raw"} {
		add(thirdCase{name: "snell 6 mihomo " + mode, from: clash("snell", tcp("m-snell6-"+mode), obj{"psk": long, "version": 6, "mode": mode, "reuse": mode == "default"}), udp: true})
	}
	add(thirdCase{name: "snell wrong psk", from: sb("snell", tcp("snell5"), obj{"version": 4, "psk": "another-long-psk"}), bad: true})

	x, front := through(tcp("stls1"), 1, clientTLS())
	add(thirdCase{name: "shadowtls 1", from: x, more: front, half: true})
	x, front = through(tcp("stls2"), 2, utls())
	add(thirdCase{name: "shadowtls 2", from: x, more: front})
	x, front = through(tcp("stls3"), 3, utls())
	add(thirdCase{name: "shadowtls 3", again: true, from: x, more: front})
	x, front = through(tcp("stls3"), 3, clientTLS())
	front[0]["password"] = "wrong"
	add(thirdCase{name: "shadowtls 3 wrong password", from: x, more: front, bad: true})
	shadow := func(name, plugin string, options obj) obj {
		return clash("ss", tcp(name), obj{"cipher": "aes-256-gcm", "password": e2ePass, "plugin": plugin, "plugin-opts": options, "client-fingerprint": "chrome"})
	}
	add(thirdCase{name: "shadowsocks shadowtls 2 mihomo", from: shadow("m-ss-stls2", "shadow-tls", obj{"host": "test.local", "password": "s", "version": 2, "skip-cert-verify": true}), udp: true})
	add(thirdCase{name: "shadowsocks shadowtls 3 mihomo", from: shadow("m-ss-stls3", "shadow-tls", obj{"host": "test.local", "password": "s", "version": 3, "skip-cert-verify": true}), udp: true})
	add(thirdCase{name: "shadowsocks obfs http", from: shadow("m-ss-http", "obfs", obj{"mode": "http", "host": "example.com"}), udp: true})
	add(thirdCase{name: "shadowsocks obfs tls", from: shadow("m-ss-tls", "obfs", obj{"mode": "tls"}), udp: true})
	add(thirdCase{name: "shadowsocks obfs of sing-box", from: sb("shadowsocks", tcp("m-ss-tls"), obj{"method": "aes-256-gcm", "password": e2ePass, "plugin": "obfs-local", "plugin_opts": "obfs=tls;obfs-host=example.com"})})
	add(thirdCase{name: "shadowsocks obfs link", link: fmt.Sprintf("ss://aes-256-gcm:%s@127.0.0.1:%d?plugin=obfs-local%%3Bobfs%%3Dhttp%%3Bobfs-host%%3Dexample.com#x", e2ePass, tcp("m-ss-http"))})
	add(thirdCase{name: "shadowsocks restls", from: shadow("m-ss-rest", "restls", obj{"host": "test.local", "password": "s", "version-hint": "tls13", "skip-cert-verify": true}), udp: true})
	add(thirdCase{name: "shadowsocks restls tls 1.2", from: shadow("m-ss-rest12", "restls", obj{"host": "test.local", "password": "s", "version-hint": "tls12", "restls-script": script, "skip-cert-verify": true}), udp: true})
	add(thirdCase{name: "shadowsocks udp over tcp", from: sb("shadowsocks", tcp("ss"), obj{"method": "2022-blake3-aes-128-gcm", "password": e2eSS128, "udp_over_tcp": true}), udp: true})

	for _, transport := range []string{"tcp", "udp"} {
		add(thirdCase{name: "mieru " + transport, again: true, from: clash("mieru", port["m-mieru-"+transport], obj{"transport": map[string]string{"tcp": "TCP", "udp": "UDP"}[transport], "username": "u", "password": e2ePass}), udp: true})
	}
	add(thirdCase{name: "mieru no wait", from: clash("mieru", tcp("m-mieru-tcp"), obj{"transport": "TCP", "username": "u", "password": e2ePass, "handshake-mode": "HANDSHAKE_NO_WAIT", "multiplexing": "MULTIPLEXING_HIGH"}), udp: true})
	add(thirdCase{name: "mieru range", from: clash("mieru", 0, obj{"port-range": fmt.Sprintf("%d-%d", tcp("m-mieru-tcp"), tcp("m-mieru-tcp")), "transport": "TCP", "username": "u", "password": e2ePass}), udp: true})
	add(thirdCase{name: "mieru link", link: fmt.Sprintf("mierus://u:%s@127.0.0.1?port=%d&protocol=TCP#x", e2ePass, tcp("m-mieru-tcp"))})

	add(thirdCase{name: "sudoku", again: true, from: clash("sudoku", tcp("m-sudoku"), obj{"key": "a key"}), udp: true})
	add(thirdCase{name: "sudoku ascii", from: clash("sudoku", tcp("m-sudoku-ascii"), obj{"key": "a key", "table-type": "prefer_ascii", "aead-method": "aes-128-gcm", "http-mask": false}), udp: true})
	add(thirdCase{name: "sudoku packed", from: clash("sudoku", tcp("m-sudoku-packed"), obj{"key": "a key", "table-type": "up_ascii_down_entropy", "enable-pure-downlink": false, "path-root": "root", "padding-min": 0, "padding-max": 5}), udp: true})
	add(thirdCase{name: "sudoku custom tables", from: clash("sudoku", tcp("m-sudoku-custom"), obj{"key": "a key", "custom-tables": []string{"xpxvvpvv", "vxpvxvvp"}}), udp: true})
	add(thirdCase{name: "sudoku wrong key", from: clash("sudoku", tcp("m-sudoku"), obj{"key": "another key"}), bad: true})

	add(thirdCase{name: "naive", again: true, from: sb("naive", tcp("naive"), obj{"username": "u", "password": e2ePass, "tls": utls(), "udp_over_tcp": true}), udp: true, half: true})
	add(thirdCase{name: "naive quic", again: true, from: sb("naive", udp("naive-quic"), obj{"username": "u", "password": e2ePass, "tls": clientTLS(), "quic": true, "udp_over_tcp": true}), udp: true})
	add(thirdCase{name: "naive wrong password", from: sb("naive", tcp("naive"), obj{"username": "u", "password": "no", "tls": clientTLS()}), bad: true})

	add(thirdCase{name: "trusttunnel", again: true, from: clash("trusttunnel", tcp("m-trust"), obj{"username": "u", "password": e2ePass, "sni": "test.local", "skip-cert-verify": true, "client-fingerprint": "chrome"}), udp: true})
	add(thirdCase{name: "trusttunnel quic", again: true, from: clash("trusttunnel", tcp("m-trust"), obj{"username": "u", "password": e2ePass, "sni": "test.local", "skip-cert-verify": true, "quic": true}), udp: true})

	add(thirdCase{name: "hysteria 1", again: true, from: sb("hysteria", udp("hy1"), obj{"auth_str": e2ePass, "up_mbps": 500, "down_mbps": 500, "tls": clientTLS("hysteria")}), udp: true, half: true})
	add(thirdCase{name: "hysteria 1 obfs", from: clash("hysteria", udp("hy1-obfs"), obj{"auth-str": e2ePass, "up": "500 Mbps", "down": "500 Mbps", "obfs": "o", "sni": "test.local", "skip-cert-verify": true}), udp: true})
	add(thirdCase{name: "hysteria 1 wrong password", from: sb("hysteria", udp("hy1"), obj{"auth_str": "no", "up_mbps": 500, "down_mbps": 500, "tls": clientTLS("hysteria")}), bad: true})

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { runThird(t, e, c) })
	}
	for _, c := range cases {
		if !c.again {
			continue
		}
		t.Run("reconnect: "+c.name, func(t *testing.T) { reconnects(t, e, c) })
	}

	t.Run("hysteria 1 changes ports", func(t *testing.T) {
		via := &mapper{to: uint16(udp("hy1")), ports: map[uint16]bool{}}
		c := thirdCase{via: via, udp: true, from: sb("hysteria", udp("hy1"), obj{"server_ports": []string{"20000:29999"}, "hop_interval": "5s", "auth_str": e2ePass, "up_mbps": 500, "down_mbps": 500, "tls": clientTLS("hysteria")})}
		runThird(t, e, c)
		set, _ := thirdSet(t, c)
		defer set.Close()
		o, err := set.Outbound("x")
		if err != nil {
			t.Fatal(err)
		}
		via.mu.Lock()
		clear(via.ports)
		via.mu.Unlock()
		for end := time.Now().Add(11 * time.Second); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
			if err := nativeGet(e, o, "127.0.0.1"); err != nil {
				t.Fatal(err)
			}
		}
		via.mu.Lock()
		defer via.mu.Unlock()
		if len(via.ports) < 2 || via.ports[uint16(udp("hy1"))] {
			t.Errorf("the ports: %v", via.ports)
		}
	})
}

// thirdSet puts the server of the case through the importer.
func thirdSet(t *testing.T, c thirdCase) (set *config.Set, id string) {
	t.Helper()
	r := &importer.Result{}
	if id = "x"; c.link != "" {
		r, id = importer.Links(c.link), "1"
	} else {
		raw, err := json.Marshal(obj{"outbounds": append([]obj{c.from}, c.more...)})
		if err != nil {
			t.Fatal(err)
		}
		if r, err = importer.Core(raw); err != nil {
			t.Fatal(err)
		}
	}
	if len(r.Warnings) > 0 {
		t.Fatalf("the importer: %q", r.Warnings)
	}
	set, err := config.NewSetWithGroups(r.Servers, r.Groups, config.Env{Direct: c.via})
	if err != nil {
		t.Fatal(err)
	}
	return set, id
}

func runThird(t *testing.T, e *e2eEnv, c thirdCase) {
	if raceDetector && strings.Contains(c.name, "restls") {
		t.Skip("restls-client-go reads a counter without a lock, only to print it when debugging")
	}
	if raceDetector && c.name == "v2ray tls" {
		t.Skip("Xray, the server here, has a race of its own around its certificates")
	}
	set, id := thirdSet(t, c)
	defer set.Close()
	o, err := set.Outbound(id)
	if err != nil {
		t.Fatal(err)
	}
	if c.bad {
		thirdRefused(t, e, o)
		return
	}
	nativeTCP(t, e, o)
	if c.inner {
		nativeTLS(t, e, o)
	}
	if c.udp {
		nativeUDP(t, o, uni.NewTarget("127.0.0.1", uint16(e.udpPort)))
	}
	if c.half {
		nativeHalf(t, o)
	}
}

// thirdRefused: some protocols learn about a wrong password only from the silence after the first data.
func thirdRefused(t *testing.T, e *e2eEnv, o uni.Outbound) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := o.DialTCP(ctx, uni.NewTarget("127.0.0.1", uint16(e.httpPort)))
	if err != nil {
		t.Log(err)
		return
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c, "GET /body HTTP/1.1\r\nHost: x\r\n\r\n")
	if n, err := c.Read(make([]byte, 100)); err == nil {
		t.Fatalf("%d bytes have come", n)
	}
}

// nativeHalf: a program says "that is all" and waits for the answer.
func nativeHalf(t *testing.T, o uni.Outbound) {
	t.Helper()
	late, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer late.Close()
	go func() {
		c, err := late.Accept()
		if err != nil {
			return
		}
		b, _ := io.ReadAll(c)
		_, _ = c.Write(b)
		_ = c.Close()
	}()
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
	w, ok := c.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("the connection cannot end one side")
	}
	if err := w.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(c); string(got) != "question" {
		t.Fatalf("%q, %v", got, err)
	}
}

// reconnects: the network breaks everything that is open, and the server has to be reached again soon.
func reconnects(t *testing.T, e *e2eEnv, c thirdCase) {
	via := &cutter{}
	c.via = via
	set, id := thirdSet(t, c)
	defer set.Close()
	o, err := set.Outbound(id)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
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
}
