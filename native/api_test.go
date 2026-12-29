package native

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/parewes/uniconnect-core/v2/uni"
)

func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// proxied starts a core with proxies in front of a site. Everything stays on this machine.
func proxied(t *testing.T, rules string) (c *Core, m *mirror, proxy, api string, site *httptest.Server) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = fmt.Fprintf(w, "%s %s %s %d", r.Method, r.Host, r.URL.Path, len(b))
	})
	mux.HandleFunc("/204", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/endless", func(w http.ResponseWriter, _ *http.Request) { // without a length, like an old server
		conn, _, _ := http.NewResponseController(w).Hijack()
		_, _ = io.WriteString(conn, "HTTP/1.0 200 OK\r\n\r\nuntil the end")
		_ = conn.Close()
	})
	site = httptest.NewServer(mux)
	t.Cleanup(site.Close)
	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		b := make([]byte, 64<<10)
		for {
			n, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(b[:n], from)
		}
	}()
	proxy, api = freeAddress(t), freeAddress(t)
	_, port, _ := net.SplitHostPort(proxy)
	config := `{"version": 3, "log": {"level": "error"}, ` + testServers + `, "groups": [{"id": "g", "type": "select", "members": ["direct", "a"]}],
		"dns": {"hosts": {"site.example": ["203.0.113.5"], "voice.example": ["203.0.113.6"]}},
		"inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": ` + port + `}],
		"experimental": {"clash_api": {"external_controller": "` + api + `", "secret": "s3cret"}}, "rules": [` + rules + `], "default": "g"}`
	if c, err = New(Options{Config: []byte(config), Memory: MemoryOptions{Keep: true}}); err != nil {
		t.Fatal(err)
	}
	m = &mirror{tcp: site.Listener.Addr().(*net.TCPAddr).AddrPort(), udp: echo.LocalAddr().(*net.UDPAddr).AddrPort()}
	c.direct.out = m
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return
}

func through_(kind, proxy string) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: kind, Host: proxy})}}
}

func TestProxies(t *testing.T) {
	c, m, proxy, _, _ := proxied(t, `{"domain": "blocked.example", "route": "block"}`)
	for _, kind := range []string{"http", "socks5"} {
		client := through_(kind, proxy)
		for range 2 { // the second time over the same connection to the proxy
			resp, err := client.Post("http://site.example/path", "text/plain", strings.NewReader("hello"))
			if err != nil {
				t.Fatal(kind, err)
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(b) != "POST site.example /path 5" {
				t.Fatalf("%s: %q", kind, b)
			}
		}
		if resp, err := client.Get("http://site.example/endless"); err != nil {
			t.Fatal(kind, err)
		} else if b, err := io.ReadAll(resp.Body); err != nil || string(b) != "until the end" {
			t.Fatalf("%s: %q, %v", kind, b, err)
		}
		if resp, err := client.Get("http://blocked.example/"); err == nil && resp.StatusCode < 500 {
			t.Fatalf("%s: a blocked site has opened", kind)
		}
	}
	for _, to := range m.asked() {
		if to != uni.NewTarget("site.example", 80) && to != uni.NewTarget("203.0.113.5", 80) {
			t.Fatalf("somebody was dialed at %s", to)
		}
	}
	if x, up, down := c.places(); up == 0 || down == 0 || x["direct"].Down != down || x["vpn"].Down != 0 {
		t.Fatalf("%v", x)
	}
}

func TestSocksPackets(t *testing.T) {
	c, _, proxy, _, _ := proxied(t, "")
	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = conn.Write([]byte{5, 1, 0})
	b := make([]byte, 2)
	if _, err := io.ReadFull(conn, b); err != nil || b[1] != 0 {
		t.Fatal(b, err)
	}
	_, _ = conn.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	b = make([]byte, 3)
	if _, err := io.ReadFull(conn, b); err != nil || b[1] != 0 {
		t.Fatal(b, err)
	}
	at, err := readSocksAddress(conn)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.Dial("udp", at.String())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for _, head := range [][]byte{append([]byte{0, 0, 0, 1, 203, 0, 113, 9}, 0x1e, 0x61), append(append([]byte{0, 0, 0, 3, 13}, "voice.example"...), 0x1e, 0x61)} {
		_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := pc.Write(append(head, "ping"...)); err != nil {
			t.Fatal(err)
		}
		b = make([]byte, 100)
		n, err := pc.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		r := bytes.NewReader(b[3:n])
		if from, err := readSocksAddress(r); err != nil || from.Port != 7777 || !from.IP.Is4() {
			t.Fatal(from, err)
		}
		if rest, _ := io.ReadAll(r); string(rest) != "ping" {
			t.Fatalf("%q", rest)
		}
	}
	if x := c.snapshot(); len(x.Connections) != 2 || x.Connections[0].Metadata["network"] != "udp" || x.Connections[0].Download != 4 {
		t.Fatalf("%+v", x.Connections)
	}
	_ = conn.Close() // the port goes with the connection
	time.Sleep(100 * time.Millisecond)
	_, _ = pc.Write([]byte{0, 0, 0, 1, 203, 0, 113, 9, 0x1e, 0x61, 'x'})
	_ = pc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := pc.Read(b); err == nil {
		t.Fatal("the port is still open")
	}
}

func TestPassword(t *testing.T) {
	p := &proxyServer{}
	if !p.known("", "") {
		t.Error("nobody has asked for a password")
	}
	if err := json.Unmarshal([]byte(`{"users": [{"username": "u", "password": "p"}, {"username": "v", "password": "q"}]}`), &p.o); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		user, password string
		want           bool
	}{{"u", "p", true}, {"v", "q", true}, {"u", "q", false}, {"", "", false}} {
		if p.known(x.user, x.password) != x.want {
			t.Error(x)
		}
	}
}

func TestAPI(t *testing.T) {
	c, _, proxy, api, _ := proxied(t, "")
	ask := func(method, path, body, secret string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+api+path, strings.NewReader(body))
		if secret != "" {
			req.Header.Set("Authorization", "Bearer "+secret)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var v map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&v)
		return resp.StatusCode, v
	}
	for _, secret := range []string{"", "wrong"} {
		if code, _ := ask("GET", "/connections", "", secret); code != http.StatusUnauthorized {
			t.Fatalf("with the secret %q: %d", secret, code)
		}
	}
	req, _ := http.NewRequest("GET", "http://"+api+"/version", nil)
	req.Host = "evil.example" // a page that has made its name point here
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatal(err)
	}
	if code, v := ask("GET", "/version", "", "s3cret"); code != 200 || v["profile"] != ProfileName {
		t.Fatal(code, v)
	}
	if _, v := ask("GET", "/proxies/g", "", "s3cret"); v["now"] != "direct" || v["type"] != "Selector" {
		t.Fatal(v)
	}
	if code, _ := ask("PUT", "/proxies/g", `{"name": "a"}`, "s3cret"); code != http.StatusNoContent {
		t.Fatal(code)
	}
	if _, v := ask("GET", "/proxies/g", "", "s3cret"); v["now"] != "a" {
		t.Fatal(v)
	}
	if code, _ := ask("PUT", "/proxies/g", `{"name": "nobody"}`, "s3cret"); code != http.StatusBadRequest {
		t.Fatal(code)
	}
	_, _ = ask("PUT", "/proxies/g", `{"name": "direct"}`, "s3cret")
	if code, v := ask("GET", "/proxies/direct/delay?timeout=5000&url="+url.QueryEscape("http://site.example/204"), "", "s3cret"); code != 200 || v["delay"].(float64) < 1 {
		t.Fatal(code, v)
	}
	if code, _ := ask("GET", "/proxies/direct/delay?url=file:///etc/passwd", "", "s3cret"); code != http.StatusBadRequest {
		t.Fatal(code)
	}
	if code, v := ask("GET", "/dns/query?name=site.example&type=A", "", "s3cret"); code != 200 || len(v["Answer"].([]any)) != 1 {
		t.Fatal(code, v)
	}
	if code, _ := ask("PATCH", "/configs", `{"mode": "Routes"}`, "s3cret"); code != http.StatusNoContent || c.modeNow() != "Routes" {
		t.Fatal(code, c.modeNow())
	}
	if code, v := ask("GET", "/uniconnect/explain?domain=site.example&port=443", "", "s3cret"); code != 200 || v["route"] != "g" || v["dns_profile"] != "hosts" {
		t.Fatal(code, v)
	}
	if code, v := ask("GET", "/uniconnect/measure?way=direct&count=2&url="+url.QueryEscape("http://site.example/204"), "", "s3cret"); code != 200 || v["total"] == nil || v["answer"] == nil || v["failures"].(float64) != 0 || v["tls"] != nil {
		t.Fatal(code, v)
	}

	// an open connection is in the list, and can be closed there
	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT site.example:80 HTTP/1.1\r\nHost: site.example:80\r\n\r\n")
	r := bufio.NewReader(conn)
	if resp, err := http.ReadResponse(r, nil); err != nil || resp.StatusCode != 200 {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: site.example\r\n\r\n")
	if resp, err := http.ReadResponse(r, nil); err != nil || resp.StatusCode != 200 {
		t.Fatal(err)
	} else {
		_, _ = io.Copy(io.Discard, resp.Body)
	}
	_, v := ask("GET", "/connections", "", "s3cret")
	list := v["connections"].([]any)
	if len(list) != 1 {
		t.Fatal(v)
	}
	one := list[0].(map[string]any)
	if chain := one["chains"].([]any); chain[0] != "direct" || chain[1] != "g" || one["place"] != "direct" || one["metadata"].(map[string]any)["host"] != "site.example" {
		t.Fatal(one)
	}
	if code, _ := ask("DELETE", "/connections/"+one["id"].(string), "", "s3cret"); code != http.StatusNoContent {
		t.Fatal(code)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := r.ReadByte(); err == nil || errors.Is(err, errTimeout(err)) {
		t.Fatal("the connection is still open")
	}

	// the same over a WebSocket, as web panels do it
	ws, _, err := websocket.DefaultDialer.Dial("ws://"+api+"/connections?token=s3cret", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	var snap snapshot
	if err := ws.ReadJSON(&snap); err != nil || snap.Download == 0 {
		t.Fatal(err, snap)
	}
	if _, resp, err := websocket.DefaultDialer.Dial("ws://"+api+"/traffic?token=wrong", nil); err == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatal("without the secret")
	}
}

// errTimeout is err itself if it only says that nothing has come.
func errTimeout(err error) error {
	var late net.Error
	if errors.As(err, &late) && late.Timeout() {
		return err
	}
	return errors.New("another one")
}

func TestLogRepeats(t *testing.T) {
	l := newLogger(logOptions{Disabled: true})
	lines, stop := l.listen(levelWarn)
	defer stop()
	for range 5 {
		l.often("key", "the same")
	}
	l.info("not for whoever wants warnings")
	l.warn("two\nlines")
	var got []string
	for range 2 {
		got = append(got, (<-lines).Payload)
	}
	if got[0] != "the same" || got[1] != "two; lines" {
		t.Errorf("%q", got)
	}
	select {
	case x := <-lines:
		t.Errorf("one more: %q", x.Payload)
	default:
	}
}

func TestTimes(t *testing.T) {
	ms := func(list ...int) (out []time.Duration) {
		for _, x := range list {
			out = append(out, time.Duration(x)*time.Millisecond)
		}
		return
	}
	if x := timesOf(nil); x != nil {
		t.Error("a time out of nothing")
	}
	if x := timesOf(ms(30, 10, 20)); x.Median != 20 || x.Best != 10 || x.Worst != 30 || x.Spread != 15 || x.Count != 3 {
		t.Errorf("%+v", x)
	}
	if x := timesOf(ms(10, 20)); x.Median != 15 {
		t.Errorf("%+v", x)
	}
}

func TestMixedAddresses(t *testing.T) {
	var list []netip.Addr
	for _, s := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "2001:db8::1"} {
		list = append(list, netip.MustParseAddr(s))
	}
	if got := mixed(list); got[1].Is4() || len(got) != 4 {
		t.Error(got)
	}
}
