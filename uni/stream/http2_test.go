package stream

import (
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// The answer has begun, both sides are silent: a read has to end when its time is over, before it and while it waits.
func TestReadDeadline(t *testing.T) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "a")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	c, err := tls.Dial("tcp", s.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cc, err := newH2Transport(0).NewClientConn(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, upload := range []bool{true, false} {
		d, err := open(cc, http.MethodPost, s.URL, upload, func(*http.Request) {})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		b := make([]byte, 10)
		if n, err := d.Read(b); n != 1 || err != nil {
			t.Fatalf("%d %v", n, err)
		}
		_ = d.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		done := make(chan error, 1)
		go func() { _, err := d.Read(b); done <- err }()
		select {
		case err := <-done:
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("upload %v: %v", upload, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("upload %v: the read does not end", upload)
		}
	}
}
