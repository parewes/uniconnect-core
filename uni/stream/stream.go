// Package stream is how the bytes of a protocol get to the server: a plain connection, WebSocket, HTTPUpgrade,
// gRPC, HTTP/2 or XHTTP, each with or without TLS. Protocols do not know which one is used.
package stream

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
)

// Config describes the way to one server.
type Config struct {
	Type    string // "" or "raw", "ws", "httpupgrade", "grpc", "http", "xhttp"
	Path    string // for ws a "?ed=2048" at the end turns early data on, as in links and subscriptions
	Host    string
	Headers map[string]string
	TLS     *tlsx.Config

	// ws: up to this many bytes of the first data travel in the handshake, in this header.
	EarlyData       int
	EarlyDataHeader string

	// grpc
	ServiceName string
	MultiMode   bool

	XHTTP *XHTTP
}

const dialTimeout = 20 * time.Second

// Stream opens connections to one server.
type Stream struct {
	cfg    Config
	via    uni.Dialer
	server uni.Target
	dial   func(ctx context.Context) (net.Conn, error)
	close  func()
	x      *xhttp // set for xhttp: a separate downlink is taken from here
}

// New checks the config. Nothing is dialed until Dial.
func New(cfg Config, via uni.Dialer, server uni.Target) (*Stream, error) {
	s := &Stream{cfg: cfg, via: via, server: server, close: func() {}}
	if cfg.TLS != nil {
		t := *cfg.TLS
		if t.ServerName == "" {
			if t.ServerName = cfg.Host; t.ServerName == "" {
				t.ServerName = server.Name()
			}
		}
		switch cfg.Type {
		case "ws", "httpupgrade":
			t.HTTP1 = true
		case "grpc", "http":
			t.ALPN = []string{"h2"}
		case "xhttp":
			if len(t.ALPN) == 0 {
				t.ALPN = []string{"h2", "http/1.1"}
			}
		}
		if err := t.Check(); err != nil {
			return nil, err
		}
		s.cfg.TLS = &t
	}
	switch cfg.Type {
	case "", "raw", "tcp":
		s.dial = s.connect
	case "ws":
		s.dial = s.websocket
	case "httpupgrade":
		s.dial = s.httpUpgrade
	case "grpc":
		g := newGRPC(s)
		s.dial, s.close = g.dial, g.close
	case "http", "h2":
		h := newHTTP2(s)
		s.dial, s.close = h.dial, h.close
	case "xhttp", "splithttp":
		x, err := newXHTTP(s)
		if err != nil {
			return nil, err
		}
		s.dial, s.close, s.x = x.dial, x.close, x
	default:
		return nil, fmt.Errorf("unknown transport %q", cfg.Type)
	}
	return s, nil
}

func (s *Stream) Dial(ctx context.Context) (net.Conn, error) { return s.dial(ctx) }
func (s *Stream) Close()                                     { s.close() }

// Plain says that there is nothing between the protocol and TLS: Vision needs that.
func (s *Stream) Plain() bool {
	return s.cfg.TLS != nil && (s.cfg.Type == "" || s.cfg.Type == "raw" || s.cfg.Type == "tcp")
}

// connect is the connection under every transport: TCP and TLS.
func (s *Stream) connect(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	c, err := s.via.DialTCP(ctx, s.server)
	if err != nil || s.cfg.TLS == nil {
		return c, err
	}
	return s.cfg.TLS.Client(ctx, c)
}

func (s *Stream) scheme() string {
	if s.cfg.TLS != nil {
		return "https"
	}
	return "http"
}

// host is the Host header: from the config, the TLS name or the address of the server.
func (s *Stream) host() string {
	switch {
	case s.cfg.Host != "":
		return s.cfg.Host
	case s.cfg.TLS != nil:
		return s.cfg.TLS.ServerName
	}
	if p := s.server.Port; p != 80 {
		return s.server.String()
	}
	return s.server.Name()
}

func (s *Stream) headers(h http.Header) {
	for k, v := range s.cfg.Headers {
		h.Set(k, v)
	}
}

// deadline adds a read deadline to a stream that has none (the body of an HTTP response). There is no way to interrupt
// one read of such a stream, so when the time comes the whole connection is closed.
type deadline struct {
	mu      sync.Mutex
	timer   *time.Timer
	expired bool
}

func (d *deadline) set(t time.Time, stop func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	if t.IsZero() || d.expired {
		return
	}
	d.timer = time.AfterFunc(max(0, time.Until(t)), func() {
		d.mu.Lock()
		d.expired = true
		d.mu.Unlock()
		stop()
	})
}

// wrap replaces the error of a read that the deadline has interrupted.
func (d *deadline) wrap(err error) error {
	if err == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.expired {
		return os.ErrDeadlineExceeded
	}
	return err
}

// Range is a number or an interval to pick from: 5, "5" or "5-10".
type Range struct{ From, To int }

func (r *Range) UnmarshalJSON(b []byte) error {
	s := string(b)
	if s == "null" {
		return nil
	}
	if q, err := strconv.Unquote(s); err == nil {
		s = q
	}
	if s == "" {
		return nil
	}
	from, to := s, s
	for i := 1; i < len(s); i++ { // from 1: the first character may be a minus
		if s[i] == '-' {
			from, to = s[:i], s[i+1:]
			break
		}
	}
	var err1, err2 error
	r.From, err1 = strconv.Atoi(from)
	r.To, err2 = strconv.Atoi(to)
	if err := errors.Join(err1, err2); err != nil {
		return fmt.Errorf("bad range %q", s)
	}
	if r.From > r.To {
		r.From, r.To = r.To, r.From
	}
	return nil
}

func (r Range) or(from, to int) Range {
	if r.To == 0 {
		return Range{from, to}
	}
	return r
}

func (r Range) pick() int {
	if r.To <= r.From {
		return r.From
	}
	return r.From + rand.IntN(r.To-r.From+1)
}
