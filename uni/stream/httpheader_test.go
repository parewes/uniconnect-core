package stream

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/parewes/uniconnect-core/v2/uni"
)

func TestHTTPHeader(t *testing.T) {
	for _, h := range []HTTPHeader{{}, {Method: "POST", Version: "1.0", Paths: []string{"/a?b=c"}, Headers: map[string][]string{"Host": {"one.example"}, "X": {"y"}}}} {
		r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(h.request())))
		if err != nil {
			t.Fatal(err)
		}
		if h.Method != "" && (r.Method != "POST" || r.URL.String() != "/a?b=c" || r.Host != "one.example" || r.Header.Get("X") != "y" || r.ProtoMinor != 0) {
			t.Errorf("%+v", r)
		}
		if h.Method == "" && (r.Method != "GET" || r.Host == "" || !strings.Contains(r.UserAgent(), "Chrome")) {
			t.Errorf("%+v", r)
		}
	}
	for _, bad := range []HTTPHeader{{Paths: []string{"/ HTTP/1.1\r\nX: y"}}, {Headers: map[string][]string{"X": {"a\nb"}}}, {Method: "GET\r\n"}} {
		if bad.check() == nil {
			t.Errorf("%+v: accepted", bad)
		}
	}

	// the answer goes away, what comes in one piece with it stays
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nServer: x\r\n\r\n\r\nthe data")
		}
	}()
	s, err := New(Config{Type: "http-header"}, &uni.Direct{}, uni.NewTarget("127.0.0.1", uint16(l.Addr().(*net.TCPAddr).Port)))
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got, err := io.ReadAll(c); string(got) != "\r\nthe data" { // the server speaks first: the request goes by itself
		t.Errorf("%q, %v", got, err)
	}
}
