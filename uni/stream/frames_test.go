package stream

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/iotest"
)

type fixed struct {
	net.Conn
	r io.Reader
}

func (f fixed) Read(p []byte) (int, error) { return f.r.Read(p) }

func TestSmallFrames(t *testing.T) {
	settings := []byte{0, 0, 12, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 250, 0, 5, 0, 16, 0, 0}
	changed := bytes.Clone(settings)
	copy(changed[17:], []byte{0, 0, 64, 0})
	small := []byte{0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 5, 0, 0, 32, 0}
	for name, c := range map[string]struct{ in, want []byte }{
		"changed":  {append(bytes.Clone(settings), "more"...), append(bytes.Clone(changed), "more"...)},
		"small":    {small, small},
		"not them": {[]byte("HTTP/1.1 400 Bad Request"), []byte("HTTP/1.1 400 Bad Request")},
		"cut off":  {settings[:14], settings[:14]},
		"nothing":  {nil, nil},
	} {
		for _, r := range []io.Reader{bytes.NewReader(c.in), iotest.OneByteReader(bytes.NewReader(c.in))} {
			got, err := io.ReadAll(&smallFrames{Conn: fixed{r: r}, most: 16 << 10})
			if err != nil && err != io.ErrUnexpectedEOF || !bytes.Equal(got, c.want) {
				t.Errorf("%s: %x, %v", name, got, err)
			}
		}
	}

	// a long upload through them, with a server that takes bigger ones
	var got bytes.Buffer
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(&got, r.Body)
		_, _ = io.WriteString(w, "ok")
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	conn, err := tls.Dial("tcp", s.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cc, err := newH2Transport(0).NewClientConn(&smallFrames{Conn: conn, most: 16 << 10})
	if err != nil {
		t.Fatal(err)
	}
	body := bytes.Repeat([]byte("0123456789"), 300_000)
	d, err := open(cc, http.MethodPost, s.URL, true, func(*http.Request) {})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Write(body); err != nil {
		t.Fatal(err)
	}
	_ = d.up.Close()
	if answer, err := io.ReadAll(d); err != nil || string(answer) != "ok" || !bytes.Equal(got.Bytes(), body) {
		t.Fatalf("%q, %v, %d bytes of %d", answer, err, got.Len(), len(body))
	}
}
