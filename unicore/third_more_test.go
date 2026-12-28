package unicore

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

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

// TestWebSocketPlugins: v2ray-plugin is V2Ray with a fixed config, so Xray with the same one stands for it. Only without its
// multiplexer, which Xray no longer takes there: for that see TestRealServers.
func TestWebSocketPlugins(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e")
	}
	e := newEnv(t)
	ss, plain, secure, upgrade := freePort(t), freePort(t), freePort(t), freePort(t)
	startCore(t, obj{
		"log":       obj{"level": "error"},
		"inbounds":  []any{obj{"type": "shadowsocks", "tag": "ss", "listen": "127.0.0.1", "listen_port": ss, "method": "aes-128-gcm", "password": e2ePass}},
		"outbounds": []any{obj{"type": "direct", "tag": "direct"}},
	})
	door := func(at int, stream obj) obj {
		return obj{"protocol": "dokodemo-door", "listen": "127.0.0.1", "port": at, "settings": obj{"address": "127.0.0.1", "port": 9527, "network": "tcp"}, "streamSettings": stream}
	}
	ws := obj{"path": "/v2"}
	startXrayServer(t, obj{
		"log": obj{"loglevel": "error"},
		"inbounds": []any{
			door(plain, obj{"network": "ws", "wsSettings": ws}),
			door(upgrade, obj{"network": "httpupgrade", "httpupgradeSettings": ws}),
			door(secure, obj{"network": "ws", "wsSettings": ws, "security": "tls",
				"tlsSettings": obj{"certificates": []any{obj{"certificateFile": e.certPath, "keyFile": e.keyPath, "oneTimeLoading": true}}}}),
		},
		"outbounds": []any{obj{"protocol": "freedom", "settings": obj{"redirect": fmt.Sprintf("127.0.0.1:%d", ss), "firewall": []any{obj{"action": "allow"}}}}},
	})
	clash := func(at int, plugin string, options obj) obj {
		options["mode"] = "websocket"
		return obj{"type": "clash", "tag": "x", "proxy": obj{"name": "p", "type": "ss", "server": "127.0.0.1", "port": at, "cipher": "aes-128-gcm", "password": e2ePass,
			"plugin": plugin, "plugin-opts": options}}
	}
	for _, c := range []thirdCase{
		{name: "v2ray without mux", from: clash(plain, "v2ray-plugin", obj{"path": "/v2", "mux": false})},
		{name: "v2ray tls", from: clash(secure, "v2ray-plugin", obj{"path": "/v2", "mux": false, "host": "test.local", "tls": true, "skip-cert-verify": true})},
		{name: "v2ray http upgrade", from: clash(upgrade, "v2ray-plugin", obj{"path": "/v2", "mux": false, "v2ray-http-upgrade": true})},
		{name: "v2ray of sing-box", from: obj{"type": "shadowsocks", "tag": "x", "server": "127.0.0.1", "server_port": plain, "method": "aes-128-gcm", "password": e2ePass,
			"plugin": "v2ray-plugin", "plugin_opts": "path=/v2;host=test.local;mux=0"}},
		{name: "v2ray link", link: fmt.Sprintf("ss://aes-128-gcm:%s@127.0.0.1:%d?plugin=v2ray-plugin%%3Bpath%%3D%%2Fv2%%3Bmux%%3D0#x", e2ePass, plain)},
		{name: "gost", from: clash(gostServer(t, ss), "gost-plugin", obj{"path": "/gost", "mux": true})},
	} {
		t.Run(c.name, func(t *testing.T) { runThird(t, e, c) })
	}
}
