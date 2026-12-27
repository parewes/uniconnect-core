// Package snell is the client of Snell, the protocol of Surge, versions 1 to 6. There is no public description; the framing
// follows the implementations in mihomo and sing-snell.
package snell

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

type Config struct {
	Server  uni.Target
	PSK     string
	Version int           // 4 by default; 5 is 4 for a client
	Mode    string        // version 6: default, unshaped, unsafe-raw
	Reuse   bool          // versions 4 and 6: a connection serves one request after another; version 2 always does
	Stream  stream.Config // plain TCP or a disguise
}

const (
	cmdConnect = 1
	cmdReuse   = 5 // connect, and the connection stays for the next request
	cmdUDP     = 6

	replyTunnel = 0
	replyError  = 2

	idleTime = 15 * time.Second
	maxIdle  = 10
)

type client struct {
	c      Config
	psk    []byte
	framer func(net.Conn) framer
	reuse  bool
	stream *stream.Stream

	mu     sync.Mutex
	idle   []*conn
	sweep  *time.Timer
	closed bool
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	if c.PSK == "" {
		return nil, errors.New("snell: empty psk")
	}
	s := &client{c: c, psk: []byte(c.PSK)}
	switch c.Version {
	case 1, 2, 3:
		s.framer = func(n net.Conn) framer { return newOld(n, s.psk, c.Version == 1) }
		s.reuse = c.Version == 2
	case 0, 4, 5:
		s.c.Version = 4
		s.framer = func(n net.Conn) framer { return newV4(n, s.psk) }
		s.reuse = c.Reuse
	case 6:
		if len(s.psk) < 12 || len(s.psk) > 255 {
			return nil, errors.New("snell: the psk of version 6 has 12 to 255 characters")
		}
		var profile *v6Profile
		switch c.Mode {
		case "", "default":
			profile = newV6Profile(s.psk)
		case "unshaped", "unsafe-raw":
		default:
			return nil, fmt.Errorf("snell: unknown mode %q", c.Mode)
		}
		s.framer = func(n net.Conn) framer { return newV6(n, s.psk, profile, c.Mode == "unsafe-raw") }
		s.reuse = c.Reuse
	default:
		return nil, fmt.Errorf("snell: unknown version %d", c.Version)
	}
	if c.Mode != "" && c.Version != 6 {
		return nil, errors.New("snell: only version 6 has modes")
	}
	var err error
	if s.stream, err = stream.New(c.Stream, via, c.Server); err != nil {
		return nil, fmt.Errorf("snell: %w", err)
	}
	return s, nil
}

// framer cuts a stream into sealed records.
type framer interface {
	read() ([]byte, error) // errEnd: the end of what is said in this request
	// write sends p; whole: as one record. Nothing to send is the end of a request.
	write(p []byte, whole bool) error
}

var errEnd = errors.New("snell: end of the request")

func (s *client) connect(ctx context.Context) (*conn, error) {
	c, err := s.stream.Dial(ctx)
	if err != nil {
		return nil, err
	}
	return &conn{Conn: c, f: s.framer(c)}, nil
}

func (s *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	host := to.Name()
	if len(host) > 255 || host == "" {
		return nil, errors.New("snell: bad address")
	}
	head := append([]byte{1, cmdConnect, 0, byte(len(host))}, host...)
	if s.reuse {
		head[1] = cmdReuse
	}
	head = binary.BigEndian.AppendUint16(head, to.Port)
	for c := s.take(); c != nil; c = s.take() { // one that has been idle may be dead
		if c.f.write(head, false) == nil {
			return &request{conn: c, s: s}, nil
		}
		_ = c.Conn.Close()
	}
	c, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	if err := wire.Handshake(ctx, c.Conn, func() error { return c.f.write(head, false) }); err != nil {
		return nil, err
	}
	if s.reuse {
		return &request{conn: c, s: s}, nil
	}
	return c, nil
}

func (s *client) ListenUDP(ctx context.Context, _ uni.Target) (uni.PacketConn, error) {
	if s.c.Version < 3 {
		return nil, uni.ErrNoUDP
	}
	c, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	if err := wire.Handshake(ctx, c.Conn, func() error {
		if err := c.f.write([]byte{1, cmdUDP, 0}, false); err != nil || s.c.Version < 4 {
			return err
		}
		return c.answer()
	}); err != nil {
		return nil, err
	}
	return &packets{c}, nil
}

func (s *client) Close() error {
	s.mu.Lock()
	idle := s.idle
	s.idle, s.closed = nil, true
	if s.sweep != nil {
		s.sweep.Stop()
	}
	s.mu.Unlock()
	for _, c := range idle {
		_ = c.Conn.Close()
	}
	s.stream.Close()
	return nil
}

// ---------- connections that wait for the next request ----------

func (s *client) take() *conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	for n := len(s.idle); n > 0; n = len(s.idle) {
		c := s.idle[n-1]
		s.idle = s.idle[:n-1]
		if time.Since(c.since) < idleTime {
			return c
		}
		_ = c.Conn.Close()
	}
	return nil
}

func (s *client) put(c *conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(s.idle) >= maxIdle {
		_ = c.Conn.Close()
		return
	}
	c.since, c.answered, c.left = time.Now(), false, nil
	s.idle = append(s.idle, c)
	if s.sweep == nil {
		s.sweep = time.AfterFunc(idleTime, s.clean)
	}
}

func (s *client) clean() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.idle) > 0 && time.Since(s.idle[0].since) >= idleTime {
		_ = s.idle[0].Conn.Close()
		s.idle = s.idle[1:]
	}
	if s.sweep = nil; len(s.idle) > 0 && !s.closed {
		s.sweep = time.AfterFunc(time.Until(s.idle[0].since.Add(idleTime))+time.Millisecond, s.clean)
	}
}

// ---------- a connection ----------

type conn struct {
	net.Conn
	f        framer
	answered bool   // reader only
	left     []byte // reader only
	since    time.Time

	wmu sync.Mutex
}

func (c *conn) next() (err error) {
	for len(c.left) == 0 && err == nil {
		c.left, err = c.f.read()
	}
	return
}

func (c *conn) full(p []byte) error {
	for len(p) > 0 {
		if err := c.next(); err != nil {
			return err
		}
		n := copy(p, c.left)
		p, c.left = p[n:], c.left[n:]
	}
	return nil
}

// answer reads what the server says before the data.
func (c *conn) answer() error {
	if c.answered {
		return nil
	}
	var b [3]byte
	if err := c.full(b[:1]); err != nil {
		return err
	}
	c.answered = true
	switch b[0] {
	case replyTunnel:
		return nil
	case replyError:
	default:
		return fmt.Errorf("snell: unknown answer %d", b[0])
	}
	if err := c.full(b[1:]); err != nil {
		return err
	}
	text := make([]byte, b[2])
	if err := c.full(text); err != nil {
		return err
	}
	return fmt.Errorf("snell: the server refuses: %s (%d)", text, b[1])
}

func (c *conn) read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	err := c.answer()
	if err == nil {
		err = c.next()
	}
	if err != nil {
		return 0, err
	}
	n := copy(p, c.left)
	c.left = c.left[n:]
	return n, nil
}

func (c *conn) Read(p []byte) (int, error) {
	n, err := c.read(p)
	if errors.Is(err, errEnd) {
		err = io.EOF
	}
	return n, err
}

func (c *conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := c.f.write(p, false); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *conn) CloseWrite() error { return wire.CloseWrite(c.Conn) }

// request is one of several on a connection.
type request struct {
	*conn
	s *client

	mu       sync.Mutex
	finished bool // we have said everything
	theirs   bool // the server has
	closed   bool
	failed   bool
}

func (r *request) Read(p []byte) (int, error) {
	r.mu.Lock()
	over, closed := r.theirs, r.closed
	r.mu.Unlock()
	switch {
	case closed:
		return 0, net.ErrClosed
	case over:
		return 0, io.EOF
	}
	n, err := r.conn.read(p)
	if err != nil {
		end := errors.Is(err, errEnd) // and not the end of the connection
		r.mu.Lock()
		r.theirs, r.failed = end, r.failed || !end
		r.mu.Unlock()
		if end {
			err = io.EOF
		}
	}
	return n, err
}

func (r *request) Write(p []byte) (int, error) {
	r.mu.Lock()
	over := r.finished
	r.mu.Unlock()
	if over {
		return 0, net.ErrClosed
	}
	n, err := r.conn.Write(p)
	if err != nil {
		r.mu.Lock()
		r.failed = true
		r.mu.Unlock()
	}
	return n, err
}

func (r *request) CloseWrite() error {
	r.mu.Lock()
	first := !r.finished
	r.finished = true
	r.mu.Unlock()
	if !first {
		return nil
	}
	r.wmu.Lock()
	defer r.wmu.Unlock()
	return r.f.write(nil, false)
}

// Close keeps the connection if both sides have said that this is the end: otherwise data of this request could still come.
func (r *request) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	good := r.theirs && !r.failed
	r.mu.Unlock()
	if good && r.CloseWrite() == nil && r.Conn.SetDeadline(time.Time{}) == nil {
		r.s.put(r.conn)
		return nil
	}
	return r.Conn.Close()
}

// ---------- UDP ----------

type packets struct{ c *conn }

func (p *packets) WriteTo(b []byte, to uni.Target) (int, error) {
	head := []byte{1}
	switch {
	case to.IsDomain():
		if len(to.Host) > 255 {
			return 0, errors.New("snell: domain name is too long")
		}
		head = append(append(head, byte(len(to.Host))), to.Host...)
	case to.IP.Is4():
		head = append(append(head, 0, 4), to.IP.AsSlice()...)
	default:
		head = append(append(head, 0, 6), to.IP.AsSlice()...)
	}
	head = binary.BigEndian.AppendUint16(head, to.Port)
	if len(head)+len(b) > maxRecord {
		return 0, errors.New("snell: the packet is too long")
	}
	p.c.wmu.Lock()
	defer p.c.wmu.Unlock()
	if err := p.c.f.write(append(head, b...), true); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *packets) ReadFrom(b []byte) (int, uni.Target, error) {
	for {
		if err := p.c.answer(); err != nil {
			return 0, uni.Target{}, err
		}
		if err := p.c.next(); err != nil {
			if errors.Is(err, errEnd) {
				err = io.EOF
			}
			return 0, uni.Target{}, err
		}
		x := p.c.left
		p.c.left = nil
		size := 4
		if x[0] == 6 {
			size = 16
		} else if x[0] != 4 {
			continue
		}
		if len(x) < 1+size+2 {
			continue
		}
		ip, _ := netip.AddrFromSlice(x[1 : 1+size])
		return copy(b, x[1+size+2:]), uni.Target{IP: ip.Unmap(), Port: binary.BigEndian.Uint16(x[1+size:])}, nil
	}
}

func (p *packets) SetReadDeadline(t time.Time) error { return p.c.Conn.SetReadDeadline(t) }
func (p *packets) Close() error                      { return p.c.Conn.Close() }
