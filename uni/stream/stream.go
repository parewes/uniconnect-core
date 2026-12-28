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
	"strconv"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/mux"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
)

// Config describes the way to one server.
type Config struct {
	Type    string // "" or "raw", "ws", "httpupgrade", "grpc", "http", "xhttp", "mkcp", "http-header", "obfs-http", "obfs-tls", "shadowtls", "restls"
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
	KCP   KCP // mkcp
	// http-header: what goes before the data.
	Header HTTPHeader

	// ws, httpupgrade: the plugins of Shadowsocks put one stream of a multiplexer inside: "v2ray" (v2ray-plugin) or "gost"
	// (gost-plugin). The latter also works without them, for the relay of gost: there
	// Version is that of smux, 1 by default; gost itself has 2 for the listener mtcp and 1 for the others.
	Mux string

	// shadowtls, restls
	Password string
	Version  int    // shadowtls: 1, 2, 3
	Script   string // restls
	Hint     string // restls: "tls12" or "tls13", what the borrowed site speaks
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
	case "obfs-http":
		s.dial = s.over(func(_ context.Context, c net.Conn) (net.Conn, error) {
			return &obfsHTTP{Conn: c, host: s.obfsHost(true)}, nil
		})
	case "obfs-tls":
		s.dial = s.over(func(_ context.Context, c net.Conn) (net.Conn, error) {
			return &obfsTLS{Conn: c, host: s.obfsHost(false)}, nil
		})
	case "shadowtls":
		if err := s.checkShadowTLS(); err != nil {
			return nil, err
		}
		s.dial = s.shadowTLS
	case "restls":
		r, err := s.restls()
		if err != nil {
			return nil, err
		}
		s.dial = s.over(r)
	case "http-header":
		if err := s.cfg.Header.check(); err != nil {
			return nil, err
		}
		s.dial = s.httpHeader
	case "mkcp", "kcp":
		if cfg.TLS != nil && cfg.TLS.Reality != nil {
			return nil, errors.New("REALITY does not work over mKCP")
		}
		if err := s.cfg.KCP.normalize(); err != nil {
			return nil, err
		}
		if _, err := kcpMasks(cfg.KCP.Masks); err != nil {
			return nil, err
		}
		s.dial = s.mkcp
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
	switch cfg.Mux {
	case "":
	case "v2ray", "gost":
		if raw := cfg.Type == "" || cfg.Type == "raw"; cfg.Type != "ws" && cfg.Type != "httpupgrade" && !(raw && cfg.Mux == "gost") {
			return nil, fmt.Errorf("the multiplexer %s does not go inside of the transport %s", cfg.Mux, cfg.Type)
		}
		below := s.dial
		s.dial = func(ctx context.Context) (net.Conn, error) {
			c, err := below(ctx)
			if err != nil {
				return nil, err
			}
			if cfg.Mux == "v2ray" {
				return mux.NewCool(c, uni.NewTarget("127.0.0.1", 0))
			}
			return gostMux(c, cfg.Version)
		}
	default:
		return nil, fmt.Errorf("unknown multiplexer %q", cfg.Mux)
	}
	return s, nil
}

// Pipe is a stream as a server for others to go through: whatever is dialed, the connection leads to the server itself.
func Pipe(cfg Config, via uni.Dialer, server uni.Target) (uni.Outbound, error) {
	s, err := New(cfg, via, server)
	if err != nil {
		return nil, err
	}
	return pipe{s}, nil
}

type pipe struct{ s *Stream }

func (p pipe) DialTCP(ctx context.Context, _ uni.Target) (net.Conn, error) { return p.s.Dial(ctx) }
func (p pipe) ListenUDP(context.Context, uni.Target) (uni.PacketConn, error) {
	return nil, uni.ErrNoUDP
}
func (p pipe) Close() error { p.s.Close(); return nil }

// over puts a layer directly on TCP: the TLS of the config, if any, belongs to the layer.
func (s *Stream) over(layer func(context.Context, net.Conn) (net.Conn, error)) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		c, err := s.via.DialTCP(ctx, s.server)
		if err != nil {
			return nil, err
		}
		out, err := layer(ctx, c)
		if err != nil {
			_ = c.Close()
		}
		return out, err
	}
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

// obfsHost is the name simple-obfs shows.
func (s *Stream) obfsHost(port bool) string {
	name := s.cfg.Host
	if name == "" {
		name = s.server.Name()
	}
	if port && s.server.Port != 80 {
		name = net.JoinHostPort(name, strconv.Itoa(int(s.server.Port)))
	}
	return name
}

func (s *Stream) headers(h http.Header) {
	for k, v := range s.cfg.Headers {
		h.Set(k, v)
	}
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
