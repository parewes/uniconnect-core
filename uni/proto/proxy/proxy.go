// Package proxy has the clients of the two classic proxies: SOCKS5 and HTTP CONNECT.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/browser"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

// Config describes a proxy.
type Config struct {
	Server   uni.Target
	Username string
	Password string
	TLS      *tlsx.Config // HTTPS proxy; for SOCKS5 nil
	Headers  map[string]string
}

const timeout = 15 * time.Second

// ---------- SOCKS5 ----------

type socks struct {
	c   Config
	via uni.Dialer
	s   *stream.Stream
}

func NewSOCKS5(c Config, via uni.Dialer) (uni.Outbound, error) {
	if len(c.Username) > 255 || len(c.Password) > 255 {
		return nil, errors.New("socks: the name and the password must be at most 255 bytes")
	}
	s, err := stream.New(stream.Config{TLS: c.TLS}, via, c.Server)
	if err != nil {
		return nil, fmt.Errorf("socks: %w", err)
	}
	return &socks{c: c, via: via, s: s}, nil
}

var socksErrors = []string{"", "general failure", "not allowed by the rules", "network unreachable", "host unreachable",
	"connection refused", "TTL expired", "command not supported", "address type not supported"}

// request logs in and sends a command. It returns the address in the answer.
func (s *socks) request(ctx context.Context, command byte, to uni.Target) (net.Conn, uni.Target, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := s.s.Dial(ctx)
	if err != nil {
		return nil, uni.Target{}, err
	}
	var bound uni.Target
	err = wire.Handshake(ctx, c, func() error {
		hello := []byte{5, 1, 0}
		if s.c.Username != "" {
			hello = []byte{5, 2, 0, 2}
		}
		if _, err := c.Write(hello); err != nil {
			return err
		}
		var h [3]byte
		if _, err := io.ReadFull(c, h[:2]); err != nil {
			return err
		}
		if h[0] != 5 {
			return errors.New("socks: the server is not SOCKS5")
		}
		switch h[1] {
		case 0:
		case 2:
			b := append([]byte{1, byte(len(s.c.Username))}, s.c.Username...)
			b = append(append(b, byte(len(s.c.Password))), s.c.Password...)
			if _, err := c.Write(b); err != nil {
				return err
			}
			if _, err := io.ReadFull(c, h[:2]); err != nil {
				return err
			}
			if h[1] != 0 {
				return errors.New("socks: wrong name or password")
			}
		default:
			return errors.New("socks: the server wants a login")
		}
		b, err := wire.AppendHostPort([]byte{5, command, 0}, wire.Socks, to)
		if err != nil {
			return err
		}
		if _, err := c.Write(b); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return err
		}
		if code := int(h[1]); code != 0 {
			if code < len(socksErrors) {
				return errors.New("socks: " + socksErrors[code])
			}
			return fmt.Errorf("socks: error %d", code)
		}
		bound, err = wire.ReadHostPort(c, wire.Socks)
		return err
	})
	if err != nil {
		return nil, bound, err
	}
	return c, bound, nil
}

func (s *socks) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	c, _, err := s.request(ctx, 1, to)
	return c, err
}

func (s *socks) ListenUDP(ctx context.Context, _ uni.Target) (uni.PacketConn, error) {
	control, relay, err := s.request(ctx, 3, uni.NewTarget("0.0.0.0", 0))
	if err != nil {
		return nil, err
	}
	if !relay.IsDomain() && relay.IP.IsUnspecified() { // "the same address you are talking to"
		relay = uni.Target{Host: s.c.Server.Host, IP: s.c.Server.IP, Port: relay.Port}
	}
	pc, err := s.via.ListenUDP(ctx, relay)
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	u := &socksPacket{PacketConn: pc, control: control, relay: relay}
	go func() { // the relay lives as long as the control connection
		_, _ = io.Copy(io.Discard, control)
		_ = pc.Close()
	}()
	return u, nil
}

func (s *socks) Close() error {
	s.s.Close()
	return nil
}

type socksPacket struct {
	uni.PacketConn
	control net.Conn
	relay   uni.Target
}

func (c *socksPacket) WriteTo(p []byte, to uni.Target) (int, error) {
	b, err := wire.AppendHostPort(make([]byte, 3, len(p)+280), wire.Socks, to)
	if err != nil {
		return 0, err
	}
	if _, err := c.PacketConn.WriteTo(append(b, p...), c.relay); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socksPacket) ReadFrom(p []byte) (int, uni.Target, error) {
	b := make([]byte, len(p)+280)
	for {
		n, _, err := c.PacketConn.ReadFrom(b)
		if err != nil {
			return 0, uni.Target{}, err
		}
		if n < 4 || b[2] != 0 { // fragments are not supported by anyone
			continue
		}
		r := bytes.NewReader(b[3:n])
		from, err := wire.ReadHostPort(r, wire.Socks)
		if err != nil {
			continue
		}
		return copy(p, b[n-r.Len():n]), from, nil
	}
}

func (c *socksPacket) Close() error { return errors.Join(c.control.Close(), c.PacketConn.Close()) }

// ---------- HTTP CONNECT ----------

type httpProxy struct {
	c Config
	s *stream.Stream
}

func NewHTTP(c Config, via uni.Dialer) (uni.Outbound, error) {
	if c.TLS != nil {
		t := *c.TLS
		t.HTTP1 = true
		c.TLS = &t
	}
	s, err := stream.New(stream.Config{TLS: c.TLS}, via, c.Server)
	if err != nil {
		return nil, fmt.Errorf("http: %w", err)
	}
	return &httpProxy{c: c, s: s}, nil
}

func (h *httpProxy) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := h.s.Dial(ctx)
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(c)
	err = wire.Handshake(ctx, c, func() error {
		req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: to.String()}, Host: to.String(), Header: http.Header{}}
		req.Header.Set("User-Agent", browser.UserAgent())
		req.Header.Set("Proxy-Connection", "Keep-Alive")
		if h.c.Username != "" {
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(h.c.Username+":"+h.c.Password)))
		}
		for k, v := range h.c.Headers {
			req.Header.Set(k, v)
		}
		if err := req.Write(c); err != nil {
			return err
		}
		resp, err := http.ReadResponse(r, req)
		if err != nil {
			return err
		}
		if resp.StatusCode/100 != 2 {
			return fmt.Errorf("http: the proxy answered %s", resp.Status)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return wire.Buffered(c, r), nil
}

func (h *httpProxy) ListenUDP(context.Context, uni.Target) (uni.PacketConn, error) {
	return nil, uni.ErrNoUDP
}

func (h *httpProxy) Close() error {
	h.s.Close()
	return nil
}
