package unicore

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/edwards25519"

	"github.com/parewes/uniconnect-core/v2/uni/config"
)

// The programs of the authors of the protocols. UNICONNECT_SERVERS is the folder with them, see .github/workflows/test.yml.
func serverPrograms(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("UNICONNECT_SERVERS")
	if dir == "" {
		t.Skip("there are no programs of others here")
	}
	return dir
}

// output is what a program has said, for the log of the test.
type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// program runs until the test ends, and is ready when its port is open (0: when it says that it is running).
func program(t *testing.T, port int, env []string, name string, args ...string) *output {
	t.Helper()
	said := &output{}
	p := exec.Command(name, args...)
	p.Env = append(os.Environ(), env...)
	p.Stdout, p.Stderr = said, said
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = p.Process.Kill()
		_ = p.Wait()
		if t.Failed() {
			t.Logf("%s: %s", filepath.Base(name), said.String()[max(0, len(said.String())-2000):])
		}
	})
	for i := 0; ; i++ {
		x, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err == nil {
			_ = x.Close()
		}
		if err == nil || port == 0 && strings.Contains(said.String(), "up and running") {
			return said
		}
		if i > 50 {
			t.Fatalf("%s does not start", filepath.Base(name))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func written(t *testing.T, name, text string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestRealServers(t *testing.T) {
	dir := serverPrograms(t)
	e := newEnv(t)
	ss := freePort(t)
	startCore(t, obj{
		"log":       obj{"level": "error"},
		"inbounds":  []any{obj{"type": "shadowsocks", "tag": "ss", "listen": "127.0.0.1", "listen_port": ss, "method": "aes-128-gcm", "password": e2ePass}},
		"outbounds": []any{obj{"type": "direct", "tag": "direct"}},
	})
	clash := func(typ string, at int, extra obj) obj {
		p := obj{"name": "p", "type": typ, "server": "127.0.0.1", "port": at, "udp": true}
		for k, v := range extra {
			p[k] = v
		}
		return obj{"type": "clash", "tag": "x", "proxy": p}
	}

	// ---------- plugins of Shadowsocks ----------
	plugin := func(t *testing.T, name, options string) int {
		port := freePort(t)
		program(t, port, []string{"SS_LOCAL_HOST=127.0.0.1", fmt.Sprintf("SS_LOCAL_PORT=%d", ss), "SS_REMOTE_HOST=127.0.0.1", fmt.Sprintf("SS_REMOTE_PORT=%d", port),
			"SS_PLUGIN_OPTIONS=server;" + options}, filepath.Join(dir, name))
		return port
	}
	secure := ";tls;cert=" + e.certPath + ";key=" + e.keyPath
	for _, c := range []struct {
		name, plugin, server string
		client               obj
	}{
		{"v2ray-plugin", "v2ray-plugin", "path=/v2", obj{"path": "/v2"}},
		{"v2ray-plugin tls", "v2ray-plugin", "path=/v2;host=test.local" + secure, obj{"path": "/v2", "host": "test.local", "tls": true, "skip-cert-verify": true}},
		{"v2ray-plugin without mux", "v2ray-plugin", "path=/v2;mux=0", obj{"path": "/v2", "mux": false}},
		{"gost-plugin", "gost-plugin", "mode=mws;path=/gost", obj{"path": "/gost"}},
		{"gost-plugin without mux", "gost-plugin", "mode=ws;path=/gost", obj{"path": "/gost", "mux": false}},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.client["mode"] = "websocket"
			runThird(t, e, thirdCase{from: clash("ss", plugin(t, c.plugin, c.server), obj{"cipher": "aes-128-gcm", "password": e2ePass, "plugin": c.plugin, "plugin-opts": c.client})})
		})
	}

	// ---------- NaiveProxy: Caddy with the module of its author ----------
	t.Run("naive", func(t *testing.T) {
		port := freePort(t)
		program(t, port, []string{"XDG_DATA_HOME=" + t.TempDir(), "XDG_CONFIG_HOME=" + t.TempDir()}, filepath.Join(dir, "caddy"), "run", "--adapter", "caddyfile", "--config", written(t, "Caddyfile", fmt.Sprintf(`{
	admin off
	auto_https off
	order forward_proxy before file_server
}
:%d, test.local:%d {
	tls %s %s
	forward_proxy {
		basic_auth u %s
		hide_ip
		hide_via
		probe_resistance
		acl {
			allow 127.0.0.1/32
		}
	}
}
`, port, port, e.certPath, e.keyPath, e2ePass)))
		client := func(password string, extra obj) obj {
			tls := clientTLS()
			if extra["quic"] == nil {
				tls["utls"] = obj{"enabled": true, "fingerprint": "chrome"}
			}
			o := obj{"type": "naive", "tag": "x", "server": "127.0.0.1", "server_port": port, "username": "u", "password": password, "tls": tls}
			for k, v := range extra {
				o[k] = v
			}
			return o
		}
		t.Run("http2", func(t *testing.T) { runThird(t, e, thirdCase{from: client(e2ePass, nil)}) })
		t.Run("http3", func(t *testing.T) { runThird(t, e, thirdCase{from: client(e2ePass, obj{"quic": true})}) })
		t.Run("wrong password", func(t *testing.T) { runThird(t, e, thirdCase{from: client("no", nil), bad: true}) })
	})

	// ---------- Sudoku ----------
	secret := make([]byte, 64)
	_, _ = rand.Read(secret)
	private, err := edwards25519.NewScalar().SetUniformBytes(secret)
	if err != nil {
		t.Fatal(err)
	}
	public := hex.EncodeToString(new(edwards25519.Point).ScalarBaseMult(private).Bytes())
	_, _ = rand.Read(secret)
	half, err := edwards25519.NewScalar().SetUniformBytes(secret)
	if err != nil {
		t.Fatal(err)
	}
	split := hex.EncodeToString(half.Bytes()) + hex.EncodeToString(edwards25519.NewScalar().Subtract(private, half).Bytes())
	for _, c := range []struct {
		name   string
		server obj
		client obj
	}{
		{"sudoku", obj{}, obj{}},
		{"sudoku master key", obj{"key": public}, obj{"key": hex.EncodeToString(private.Bytes())}},
		{"sudoku split key", obj{"key": public}, obj{"key": split}},
		{"sudoku ascii without mask", obj{"ascii": "prefer_ascii", "aead": "aes-128-gcm", "httpmask": obj{"disable": true}}, obj{"table-type": "prefer_ascii", "aead-method": "aes-128-gcm", "http-mask": false}},
		{"sudoku packed", obj{"enable_pure_downlink": false}, obj{"enable-pure-downlink": false}},
	} {
		t.Run(c.name, func(t *testing.T) {
			port := freePort(t)
			o := obj{"mode": "server", "transport": "tcp", "local_port": port, "fallback_address": "", "key": "a shared key", "aead": "chacha20-poly1305", "suspicious_action": "silent",
				"padding_min": 5, "padding_max": 15, "ascii": "prefer_entropy", "enable_pure_downlink": true, "multiplex": "off", "httpmask": obj{"disable": false, "mode": "legacy"}}
			for k, v := range c.server {
				o[k] = v
			}
			raw, _ := json.Marshal(o)
			program(t, port, nil, filepath.Join(dir, "sudoku"), "-c", written(t, "config.json", string(raw)))
			p := obj{"key": "a shared key"}
			for k, v := range c.client {
				p[k] = v
			}
			runThird(t, e, thirdCase{from: clash("sudoku", port, p), udp: true})
		})
	}

	// ---------- Hysteria 1 ----------
	for _, protocol := range []string{"udp", "wechat-video"} {
		t.Run("hysteria "+protocol, func(t *testing.T) {
			port := freeUDPPort(t)
			raw, _ := json.Marshal(obj{"listen": fmt.Sprintf("127.0.0.1:%d", port), "protocol": protocol, "cert": e.certPath, "key": e.keyPath, "obfs": "o", "up_mbps": 500, "down_mbps": 500,
				"auth": obj{"mode": "password", "config": []string{e2ePass}}})
			program(t, 0, nil, filepath.Join(dir, "hysteria"), "-c", written(t, "config.json", string(raw)), "server")
			runThird(t, e, thirdCase{udp: true, from: clash("hysteria", port, obj{"auth-str": e2ePass, "up": "500 Mbps", "down": "500 Mbps", "obfs": "o", "protocol": protocol, "sni": "test.local",
				"skip-cert-verify": true})})
		})
	}

	// ---------- relay of gost ----------
	for _, c := range []struct {
		scheme, options string
		client          obj
	}{
		{"relay", "", obj{}},
		{"relay", "&nodelay=true", obj{}},
		{"relay+tls", "", obj{"tls": true, "client-fingerprint": "chrome"}},
		{"relay+mtls", "", obj{"tls": true, "mux": true}},
		{"relay+mtcp", "&mux.version=1", obj{"mux": true}},
	} {
		t.Run("gost "+c.scheme+c.options, func(t *testing.T) {
			port := freePort(t)
			program(t, port, nil, filepath.Join(dir, "gost"), "-L", fmt.Sprintf("%s://u:%s@127.0.0.1:%d?certFile=%s&keyFile=%s%s", c.scheme, e2ePass, port, e.certPath, e.keyPath, c.options))
			c.client["username"], c.client["sni"], c.client["skip-cert-verify"] = "u", "test.local", true
			for password, bad := range map[string]bool{e2ePass: false, "no": true} {
				c.client["password"] = password
				runThird(t, e, thirdCase{from: clash("gost-relay", port, c.client), udp: true, bad: bad})
			}
		})
	}

	t.Run("gost relay+mtcp with smux 2", func(t *testing.T) { // what a server has by itself; Clash has no words for it
		port := freePort(t)
		program(t, port, nil, filepath.Join(dir, "gost"), "-L", fmt.Sprintf("relay+mtcp://u:%s@127.0.0.1:%d", e2ePass, port))
		set, err := config.NewSet([]config.Server{{ID: "x", Protocol: config.GostRelay, Address: "127.0.0.1", Port: uint16(port), Username: "u", Password: e2ePass,
			Transport: &config.Transport{Type: "raw", Mux: "gost", Version: 2}}}, config.Env{})
		if err != nil {
			t.Fatal(err)
		}
		defer set.Close()
		o, err := set.Outbound("x")
		if err != nil {
			t.Fatal(err)
		}
		nativeTCP(t, e, o)
	})

	// ---------- TrustTunnel ----------
	t.Run("trusttunnel", func(t *testing.T) {
		port := freePort(t)
		users := written(t, "credentials.toml", fmt.Sprintf("[[client]]\nusername = \"u\"\npassword = %q\n", e2ePass))
		main := written(t, "vpn.toml", fmt.Sprintf("listen_address = \"127.0.0.1:%d\"\nipv6_available = false\nallow_private_network_connections = true\ncredentials_file = %q\n"+
			"[listen_protocols]\n[listen_protocols.http1]\n[listen_protocols.http2]\n[listen_protocols.quic]\n[forward_protocol]\ndirect = {}\n", port, users))
		hosts := written(t, "hosts.toml", fmt.Sprintf("[[main_hosts]]\nhostname = \"test.local\"\ncert_chain_path = %q\nprivate_key_path = %q\n", e.certPath, e.keyPath))
		program(t, port, nil, filepath.Join(dir, "trusttunnel_endpoint"), main, hosts)
		client := func(password string, quic bool) obj {
			return clash("trusttunnel", port, obj{"username": "u", "password": password, "sni": "test.local", "skip-cert-verify": true, "client-fingerprint": "chrome", "quic": quic})
		}
		t.Run("http2", func(t *testing.T) { runThird(t, e, thirdCase{from: client(e2ePass, false), udp: true}) })
		t.Run("http3", func(t *testing.T) { runThird(t, e, thirdCase{from: client(e2ePass, true), udp: true}) })
		t.Run("wrong password", func(t *testing.T) { runThird(t, e, thirdCase{from: client("no", false), bad: true}) })
	})
}

// No engine in Go has a server of ShadowsocksR, so this is the one of its authors, in Python.
func TestShadowsocksR(t *testing.T) {
	dir := serverPrograms(t)
	e := newEnv(t)
	// RC4 is among the old ciphers of OpenSSL 3, and auth_chain needs it
	conf := written(t, "openssl.cnf", "openssl_conf = a\n[a]\nproviders = b\n[b]\ndefault = c\nlegacy = c\n[c]\nactivate = 1\n")
	b64 := base64.RawURLEncoding.EncodeToString
	for _, c := range []struct{ method, protocol, obfs, users, user string }{
		{method: "aes-256-cfb", protocol: "origin", obfs: "plain"},
		{method: "aes-128-ctr", protocol: "auth_sha1_v4", obfs: "http_simple"},
		{method: "aes-192-cfb", protocol: "auth_sha1_v4", obfs: "random_head"},
		{method: "aes-128-cfb", protocol: "auth_aes128_md5", obfs: "http_post"},
		{method: "aes-256-ctr", protocol: "auth_aes128_sha1", obfs: "tls1.2_ticket_auth"},
		{method: "chacha20-ietf", protocol: "auth_aes128_md5", obfs: "tls1.2_ticket_fastauth"},
		{method: "chacha20-ietf", protocol: "auth_aes128_sha1", obfs: "plain", users: "64#12:key-of-the-user", user: "12:key-of-the-user"},
		{method: "xchacha20", protocol: "origin", obfs: "tls1.2_ticket_auth"},
		{method: "aes-192-ctr", protocol: "origin", obfs: "http_simple"},
		{method: "rc4-md5", protocol: "auth_aes128_md5", obfs: "plain"},
		{method: "none", protocol: "auth_chain_a", obfs: "plain"},
		{method: "none", protocol: "auth_chain_a", obfs: "tls1.2_ticket_auth", users: "64#12:key-of-the-user", user: "12:key-of-the-user"},
		{method: "none", protocol: "auth_chain_b", obfs: "plain"},
		{method: "aes-128-cfb", protocol: "auth_chain_b", obfs: "http_simple"},
	} {
		name := c.method + " " + c.protocol + " " + c.obfs
		if c.user != "" {
			name += " user"
		}
		t.Run(name, func(t *testing.T) {
			port := freePort(t)
			// options and not a file: the server cannot read its own list of forbidden addresses from one in this Python
			said := program(t, port, []string{"OPENSSL_CONF=" + conf}, "python3", "-W", "ignore", filepath.Join(dir, "ssr", "shadowsocks", "server.py"), "-s", "127.0.0.1", "-p", strconv.Itoa(port),
				"-k", e2ePass, "-m", c.method, "-O", c.protocol, "-G", c.users, "-o", c.obfs, "--forbidden-ip", "192.0.2.0/24", "-v")
			runThird(t, e, thirdCase{udp: true, from: obj{"type": "clash", "tag": "x", "proxy": obj{"name": "p", "type": "ssr", "server": "127.0.0.1", "port": port, "udp": true,
				"cipher": c.method, "password": e2ePass, "protocol": c.protocol, "protocol-param": c.user, "obfs": c.obfs, "obfs-param": "example.com"}}})
			runThird(t, e, thirdCase{link: "ssr://" + b64([]byte(fmt.Sprintf("127.0.0.1:%d:%s:%s:%s:%s/?protoparam=%s&obfsparam=%s&remarks=%s", port, c.protocol, c.method, c.obfs,
				b64([]byte(e2ePass)), b64([]byte(c.user)), b64([]byte("example.com")), b64([]byte("x")))))})
			if strings.Contains(said.String(), "Traceback") {
				t.Errorf("the server has met a mistake")
			}
		})
	}
}
