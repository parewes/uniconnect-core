package unicore

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtaci/smux"
)

// messages is a stream of bytes in the messages of WebSocket.
type messages struct {
	*websocket.Conn
	rest []byte
}

func (m *messages) Read(p []byte) (int, error) {
	for len(m.rest) == 0 {
		_, b, err := m.ReadMessage()
		if err != nil {
			return 0, err
		}
		m.rest = b
	}
	n := copy(p, m.rest)
	m.rest = m.rest[n:]
	return n, nil
}

func (m *messages) Write(p []byte) (int, error) {
	return len(p), m.WriteMessage(websocket.BinaryMessage, p)
}

// gostServer does what the server of gost-plugin does, with the same libraries: smux inside of WebSocket. The program
// itself is not a library.
func gostServer(t *testing.T, to int) (port int) {
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/gost" {
			http.NotFound(w, r)
			return
		}
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		session, err := smux.Server(&messages{Conn: c}, smux.DefaultConfig())
		if err != nil {
			return
		}
		defer session.Close()
		for {
			in, err := session.AcceptStream()
			if err != nil {
				return
			}
			go func() {
				defer in.Close()
				out, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", to))
				if err != nil {
					return
				}
				defer out.Close()
				go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
				_, _ = io.Copy(in, out)
			}()
		}
	}))
	t.Cleanup(s.Close)
	return s.Listener.Addr().(*net.TCPAddr).Port
}

// TestWebSocketPlugins: v2ray-plugin is V2Ray with a fixed config, so Xray with the same one stands for it.
func TestWebSocketPlugins(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e")
	}
	e := newEnv(t)
	ss, muxed, plain, secure, upgrade := freePort(t), freePort(t), freePort(t), freePort(t), freePort(t)
	startCore(t, obj{
		"log":       obj{"level": "error"},
		"inbounds":  []any{obj{"type": "shadowsocks", "tag": "ss", "listen": "127.0.0.1", "listen_port": ss, "method": "aes-128-gcm", "password": e2ePass}},
		"outbounds": []any{obj{"type": "direct", "tag": "direct"}},
	})
	door := func(at int, to string, stream obj) obj {
		return obj{"protocol": "dokodemo-door", "listen": "127.0.0.1", "port": at, "settings": obj{"address": to, "port": 9527, "network": "tcp"}, "streamSettings": stream}
	}
	ws := obj{"path": "/v2"}
	startXrayServer(t, obj{
		"log": obj{"loglevel": "error"},
		"inbounds": []any{
			door(muxed, "v1.mux.cool", obj{"network": "ws", "wsSettings": ws}),
			door(plain, "127.0.0.1", obj{"network": "ws", "wsSettings": ws}),
			door(upgrade, "127.0.0.1", obj{"network": "httpupgrade", "httpupgradeSettings": ws}),
			door(secure, "v1.mux.cool", obj{"network": "ws", "wsSettings": ws, "security": "tls",
				"tlsSettings": obj{"certificates": []any{obj{"certificateFile": e.certPath, "keyFile": e.keyPath}}}}),
		},
		"outbounds": []any{obj{"protocol": "freedom", "settings": obj{"redirect": fmt.Sprintf("127.0.0.1:%d", ss), "firewall": []any{obj{"action": "allow"}}}}},
	})
	clash := func(at int, plugin string, options obj) obj {
		options["mode"] = "websocket"
		return obj{"type": "clash", "tag": "x", "proxy": obj{"name": "p", "type": "ss", "server": "127.0.0.1", "port": at, "cipher": "aes-128-gcm", "password": e2ePass,
			"plugin": plugin, "plugin-opts": options}}
	}
	for _, c := range []thirdCase{
		{name: "v2ray", from: clash(muxed, "v2ray-plugin", obj{"path": "/v2", "host": "test.local"})},
		{name: "v2ray without mux", from: clash(plain, "v2ray-plugin", obj{"path": "/v2", "mux": false})},
		{name: "v2ray tls", from: clash(secure, "v2ray-plugin", obj{"path": "/v2", "host": "test.local", "tls": true, "skip-cert-verify": true})},
		{name: "v2ray http upgrade", from: clash(upgrade, "v2ray-plugin", obj{"path": "/v2", "mux": false, "v2ray-http-upgrade": true})},
		{name: "v2ray of sing-box", from: obj{"type": "shadowsocks", "tag": "x", "server": "127.0.0.1", "server_port": muxed, "method": "aes-128-gcm", "password": e2ePass,
			"plugin": "v2ray-plugin", "plugin_opts": "path=/v2;host=test.local"}},
		{name: "v2ray link", link: fmt.Sprintf("ss://aes-128-gcm:%s@127.0.0.1:%d?plugin=v2ray-plugin%%3Bpath%%3D%%2Fv2%%3Bmux%%3D0#x", e2ePass, plain)},
		{name: "gost", from: clash(gostServer(t, ss), "gost-plugin", obj{"path": "/gost", "mux": true})},
	} {
		t.Run(c.name, func(t *testing.T) { runThird(t, e, c) })
	}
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

// TestShadowsocksR needs the server of its authors, in Python: UNICONNECT_SSR is the folder with it, see
// .github/workflows/test.yml. No engine in Go has such a server.
func TestShadowsocksR(t *testing.T) {
	dir := os.Getenv("UNICONNECT_SSR")
	if dir == "" {
		t.Skip("there is no server of ShadowsocksR here")
	}
	e := newEnv(t)
	conf := filepath.Join(t.TempDir(), "openssl.cnf") // RC4 is among the old ciphers of OpenSSL 3, and auth_chain needs it
	if err := os.WriteFile(conf, []byte("openssl_conf = a\n[a]\nproviders = b\n[b]\ndefault = c\nlegacy = c\n[c]\nactivate = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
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
			raw, _ := json.Marshal(obj{"server": "127.0.0.1", "server_port": port, "password": e2ePass, "method": c.method, "protocol": c.protocol, "protocol_param": c.users,
				"obfs": c.obfs, "obfs_param": "", "timeout": 120, "forbidden_ip": "192.0.2.0/24"})
			file := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(file, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			said := &output{}
			server := exec.Command("python3", filepath.Join(dir, "shadowsocks", "server.py"), "-c", file, "-v")
			server.Env = append(os.Environ(), "OPENSSL_CONF="+conf)
			server.Stdout, server.Stderr = said, said
			if err := server.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = server.Process.Kill()
				_ = server.Wait()
				if t.Failed() {
					t.Logf("the server: %s", said.String()[max(0, len(said.String())-1500):])
				}
			}()
			for i := 0; ; i++ {
				x, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
				if err == nil {
					_ = x.Close()
					break
				}
				if i > 50 {
					t.Fatal("the server does not start")
				}
				time.Sleep(100 * time.Millisecond)
			}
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
