package openconnect

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/ipnet"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
)

// fake is a server that speaks like ocserv: a name, then a password with a group, then packets that come back.
func fake(t *testing.T) uni.Target {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			if r.Header.Get("Cookie") != "webvpn=s3cret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			c, rw, _ := http.NewResponseController(w).Hijack()
			defer c.Close()
			_, _ = fmt.Fprint(c, "HTTP/1.1 200 CONNECTED\r\nX-CSTP-Address: 10.9.0.2\r\nX-CSTP-Netmask: 255.255.255.0\r\nX-CSTP-Address-IP6: fd09::2/64\r\nX-CSTP-MTU: 1300\r\nX-CSTP-DPD: 30\r\nX-CSTP-Keepalive: 20\r\n\r\n")
			echo(c, rw.Reader)
			return
		}
		body, _ := io.ReadAll(r.Body)
		text := string(body)
		w.Header().Set("Content-Type", "text/xml")
		page := func(kind, inside string) {
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="%s"><version who="sg">0.1(1)</version>%s</config-auth>`, kind, inside)
		}
		switch {
		case strings.Contains(text, `type="init"`):
			page("auth-request", `<opaque is-for="sg"><x>1</x></opaque><auth id="main"><message>Your name</message><form method="post" action="/auth"><input type="text" name="username" label="Username:"/><select name="group_list"><option value="a">First</option><option value="b">Second</option></select></form></auth>`)
		case strings.Contains(text, "<username>user</username>") && strings.Contains(text, `<opaque is-for="sg"><x>1</x></opaque>`) && strings.Contains(text, "<group-select>b</group-select>") && r.URL.Path == "/auth":
			http.SetCookie(w, &http.Cookie{Name: "webvpncontext", Value: "c"})
			page("auth-request", `<auth id="main"><message>Your password</message><form method="post" action="/auth"><input type="password" name="password"/></form></auth>`)
		case strings.Contains(text, "<password>p&amp;w</password>") && r.Header.Get("Cookie") == "webvpncontext=c":
			http.SetCookie(w, &http.Cookie{Name: "webvpn", Value: "s3cret"})
			page("complete", `<auth id="success"><title>SSL VPN Service</title></auth>`)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(s.Close)
	a := s.Listener.Addr().(*net.TCPAddr).AddrPort()
	return uni.Target{IP: a.Addr(), Port: a.Port()}
}

func echo(c net.Conn, r *bufio.Reader) {
	head := make([]byte, 8)
	for {
		if _, err := io.ReadFull(r, head); err != nil {
			return
		}
		b := make([]byte, binary.BigEndian.Uint16(head[4:]))
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		if head[6] == kindData || head[6] == kindDPD {
			head[6] += map[byte]byte{kindData: 0, kindDPD: 1}[head[6]]
			_, _ = c.Write(append(append([]byte{}, head...), b...))
		}
	}
}

func dialed(t *testing.T, c Config) (*client, uni.Target) {
	t.Helper()
	c.Server = fake(t)
	c.TLS = tlsx.Config{Insecure: true, ServerName: "vpn.example"}
	if _, err := New(c, &uni.Direct{}); err != nil {
		t.Fatal(err)
	}
	if c.Path == "" {
		c.Path = "/"
	}
	return &client{c, &uni.Direct{}}, c.Server
}

func TestLoginAndPackets(t *testing.T) {
	x, _ := dialed(t, Config{Username: "user", Password: "p&w", Group: "Second"})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	came := make(chan string, 4)
	up, err := x.connect(ctx, func(p []byte) { came <- string(p) })
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	s := up.Settings()
	if len(s.Addresses) != 2 || s.Addresses[0].String() != "10.9.0.2/32" || s.Addresses[1].String() != "fd09::2/128" || s.MTU != 1300 {
		t.Errorf("%+v", s)
	}
	for _, p := range []string{"one", strings.Repeat("x", 1300)} {
		if err := up.Send([]byte(p)); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-came:
			if got != p {
				t.Errorf("%.20q", got)
			}
		case <-ctx.Done():
			t.Fatal("nothing has come back")
		}
	}
	_ = up.Close()
	select {
	case <-up.Done():
	case <-ctx.Done():
		t.Fatal("it does not end")
	}
}

func TestRefusals(t *testing.T) {
	for name, c := range map[string]Config{
		"a wrong password": {Username: "user", Password: "no", Group: "Second"},
		"no such group":    {Username: "user", Password: "p&w", Group: "Third"},
	} {
		x, _ := dialed(t, c)
		_, err := x.connect(t.Context(), func([]byte) {})
		var no *ipnet.Refused
		if !errors.As(err, &no) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := New(Config{}, &uni.Direct{}); err == nil {
		t.Error("nobody has a name")
	}
}
