package stream

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/xtaci/smux"
	"golang.org/x/net/http2"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/mux"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

// Multiplex is the multiplexing of sing-box and Clash ("multiplex", "smux"): many connections in one to the server, so
// that not every one of them has to be opened. The protocol is that of sing-mux by SagerNet (GPL-3.0).
type Multiplex struct {
	Protocol string // h2mux by default, smux, yamux
	// MaxConnections: so many connections to the server, a new one is opened if every other has MinStreams.
	MaxConnections, MinStreams int
	// MaxStreams in one connection, if MaxConnections is zero.
	MaxStreams int
	Padding    bool // the first packets get a random length
	OnlyTCP    bool // UDP goes past it
}

const (
	muxSmux = iota
	muxYamux
	muxH2

	muxIdle = 5 * time.Minute // a connection that nobody uses is closed after that
)

// muxTarget is the name that means "this is not a site, it is the multiplexer".
var muxTarget = uni.Target{Host: "sp.mux.sing-box.arpa", Port: 444}

type multiplexed struct {
	uni.Outbound
	o        Multiplex
	protocol byte

	mu     sync.Mutex
	lines  []*muxLine
	closed bool
}

// muxLine is one connection to the server.
type muxLine struct {
	ready   chan struct{} // the next two are set when it is closed
	session muxSession
	err     error

	streams int // these two under the lock of multiplexed
	idle    *time.Timer
}

type muxSession interface {
	open() (net.Conn, error)
	alive() bool
	Close() error
}

// NewMultiplex puts the connections of o into a few of its own.
func NewMultiplex(m Multiplex, o uni.Outbound) (uni.Outbound, error) {
	x := &multiplexed{Outbound: o, o: m}
	switch m.Protocol {
	case "", "h2mux":
		x.protocol = muxH2
	case "smux":
		x.protocol = muxSmux
	case "yamux":
		x.protocol = muxYamux
	default:
		return nil, fmt.Errorf("unknown multiplexing protocol %q", m.Protocol)
	}
	if m.MaxStreams == 0 && m.MaxConnections == 0 {
		x.o.MinStreams = 8
	}
	return x, nil
}

func (x *multiplexed) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	return x.stream(ctx, 0, to)
}

func (x *multiplexed) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	if x.o.OnlyTCP {
		return x.Outbound.ListenUDP(ctx, first)
	}
	c, err := x.stream(ctx, 1|2, first) // UDP, with an address in every packet
	if err != nil {
		return nil, err
	}
	return mux.NewAddressed(c, wire.Socks), nil
}

// stream asks for a connection. The answer is read together with the first data.
func (x *multiplexed) stream(ctx context.Context, flags uint16, to uni.Target) (net.Conn, error) {
	head, err := wire.AppendHostPort(binary.BigEndian.AppendUint16(nil, flags), wire.Socks, to)
	if err != nil {
		return nil, err
	}
	for attempt := 0; ; attempt++ {
		l, err := x.line(ctx)
		if err == nil {
			var c net.Conn
			if c, err = l.session.open(); err == nil {
				return wire.NewHeadConn(&muxStream{Conn: c, done: sync.OnceFunc(func() { x.release(l) })}, head, muxAnswer), nil
			}
			x.release(l)
			x.mu.Lock()
			x.drop(l)
			x.mu.Unlock()
		}
		if attempt > 0 || ctx.Err() != nil { // the connection may have died just now: one more
			return nil, fmt.Errorf("multiplexing: %w", err)
		}
	}
}

func muxAnswer(r io.Reader) error {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return err
	}
	if b[0] == 0 {
		return nil
	}
	size, shift := 0, 0
	for { // a number of varying length, then the text
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return err
		}
		if size |= int(b[0]&0x7f) << shift; b[0] < 0x80 || shift > 14 {
			break
		}
		shift += 7
	}
	text := make([]byte, min(size, 1000))
	_, _ = io.ReadFull(r, text)
	return fmt.Errorf("the server says: %s", text)
}

type muxStream struct {
	net.Conn
	done func()
}

func (s *muxStream) CloseWrite() error { return wire.CloseWrite(s.Conn) }

func (s *muxStream) Close() error {
	defer s.done()
	return s.Conn.Close()
}

// line finds a connection for one more stream, or opens one. The caller has to release it.
func (x *multiplexed) line(ctx context.Context) (*muxLine, error) {
	x.mu.Lock()
	if x.closed {
		x.mu.Unlock()
		return nil, net.ErrClosed
	}
	l := x.pick()
	if l == nil {
		l = &muxLine{ready: make(chan struct{})}
		x.lines = append(x.lines, l)
		go x.open(l)
	}
	if l.streams++; l.idle != nil {
		l.idle.Stop()
		l.idle = nil
	}
	x.mu.Unlock()
	select {
	case <-l.ready:
	case <-ctx.Done():
		x.release(l)
		return nil, context.Cause(ctx)
	}
	if l.err != nil {
		x.release(l)
		return nil, l.err
	}
	return l, nil
}

// pick follows sing-mux: the connection with the fewest streams, if it may take one more. Under mu.
func (x *multiplexed) pick() (best *muxLine) {
	x.lines = slices.DeleteFunc(x.lines, func(l *muxLine) bool {
		select {
		case <-l.ready:
		default:
			return false
		}
		if l.err != nil {
			return true
		}
		if l.session.alive() {
			return false
		}
		_ = l.session.Close()
		return true
	})
	for _, l := range x.lines {
		if best == nil || l.streams < best.streams {
			best = l
		}
	}
	switch {
	case best == nil, best.streams == 0:
		return best
	case x.o.MaxConnections > 0:
		if len(x.lines) >= x.o.MaxConnections || best.streams < x.o.MinStreams {
			return best
		}
	case x.o.MaxStreams > 0 && best.streams < x.o.MaxStreams, x.o.MaxStreams == 0 && best.streams < x.o.MinStreams:
		return best
	}
	return nil
}

func (x *multiplexed) release(l *muxLine) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if l.streams--; l.streams > 0 || x.closed {
		return
	}
	l.idle = time.AfterFunc(muxIdle, func() {
		x.mu.Lock()
		defer x.mu.Unlock()
		if l.streams == 0 {
			x.drop(l)
		}
	})
}

// drop is for a line that nobody will get any more. Under mu.
func (x *multiplexed) drop(l *muxLine) {
	x.lines = slices.DeleteFunc(x.lines, func(m *muxLine) bool { return m == l })
	select {
	case <-l.ready:
		if l.session != nil {
			_ = l.session.Close()
		}
	default: // open sees that it is not in the list
	}
}

func (x *multiplexed) open(l *muxLine) {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	s, err := x.connect(ctx)
	x.mu.Lock()
	defer x.mu.Unlock()
	if err == nil && !slices.Contains(x.lines, l) {
		_ = s.Close()
		err = net.ErrClosed
	}
	if err != nil {
		l.err = err
		x.lines = slices.DeleteFunc(x.lines, func(m *muxLine) bool { return m == l })
	} else {
		l.session = s
	}
	close(l.ready)
}

func (x *multiplexed) connect(ctx context.Context) (muxSession, error) {
	c, err := x.Outbound.DialTCP(ctx, muxTarget)
	if err != nil {
		return nil, err
	}
	head := []byte{0, x.protocol}
	if x.o.Padding {
		n := 256 + mrand.IntN(512)
		head = append(binary.BigEndian.AppendUint16([]byte{1, x.protocol, 1}, uint16(n)), make([]byte, n)...)
	}
	c = wire.NewHeadConn(c, head, nil)
	if x.o.Padding {
		c = &padded{Conn: c}
	}
	var s muxSession
	switch x.protocol {
	case muxSmux:
		o := smux.DefaultConfig()
		o.KeepAliveDisabled = true
		var m *smux.Session
		if m, err = smux.Client(c, o); err == nil {
			s = smuxSession{m}
		}
	case muxYamux:
		o := yamux.DefaultConfig()
		o.LogOutput = io.Discard
		o.StreamOpenTimeout, o.StreamCloseTimeout = dialTimeout, 5*time.Second
		var m *yamux.Session
		if m, err = yamux.Client(c, o); err == nil {
			s = yamuxSession{m}
		}
	default:
		var m *http2.ClientConn
		if m, err = newH2Transport(30 * time.Second).NewClientConn(c); err == nil {
			s = h2Session{m}
		}
	}
	if err != nil {
		_ = c.Close()
	}
	return s, err
}

type smuxSession struct{ *smux.Session }

func (s smuxSession) open() (net.Conn, error) { return s.OpenStream() }
func (s smuxSession) alive() bool             { return !s.IsClosed() }

type yamuxSession struct{ *yamux.Session }

func (s yamuxSession) open() (net.Conn, error) {
	c, err := s.OpenStream()
	if err != nil {
		return nil, err
	}
	return yamuxStream{c}, nil
}
func (s yamuxSession) alive() bool { return !s.IsClosed() }

type yamuxStream struct{ *yamux.Stream }

// CloseWrite: Close of yamux ends only our side.
func (s yamuxStream) CloseWrite() error { return s.Stream.Close() }

type h2Session struct{ *http2.ClientConn }

func (s h2Session) open() (net.Conn, error) {
	d, err := open(s.ClientConn, http.MethodConnect, "https://localhost", true, func(*http.Request) {})
	if err != nil {
		return nil, err
	}
	return tunnel{d}, nil
}
func (s h2Session) alive() bool { return s.CanTakeNewRequest() }

// Reset is for a change of the network: the next stream opens a new connection.
func (x *multiplexed) Reset() {
	x.mu.Lock()
	for _, l := range slices.Clone(x.lines) {
		x.drop(l)
	}
	x.mu.Unlock()
	if r, ok := x.Outbound.(uni.Resetter); ok {
		r.Reset()
	}
}

func (x *multiplexed) Close() error {
	x.mu.Lock()
	x.closed = true
	for _, l := range slices.Clone(x.lines) {
		x.drop(l)
	}
	x.mu.Unlock()
	return x.Outbound.Close()
}

// padded gives a random length to the first packets of both directions.
type padded struct {
	net.Conn
	mu   sync.Mutex
	sent int

	seen          int
	left, padding int // of the packet that is being read
}

const muxPadded = 16

func (c *padded) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	done := 0
	for done < len(p) && c.sent < muxPadded {
		n, more := min(len(p)-done, 65535), 256+mrand.IntN(512)
		b := wire.Buffer(4 + n + more)
		binary.BigEndian.PutUint16(b, uint16(n))
		binary.BigEndian.PutUint16(b[2:], uint16(more))
		clear(b[4+copy(b[4:], p[done:done+n]):])
		_, err := c.Conn.Write(b)
		wire.Release(b)
		if err != nil {
			return done, err
		}
		c.sent++
		done += n
	}
	if done == len(p) {
		return done, nil
	}
	n, err := c.Conn.Write(p[done:])
	return done + n, err
}

func (c *padded) Read(p []byte) (int, error) {
	for c.left == 0 {
		if c.padding > 0 {
			if _, err := io.CopyN(io.Discard, c.Conn, int64(c.padding)); err != nil {
				return 0, err
			}
			c.padding = 0
		}
		if c.seen == muxPadded {
			return c.Conn.Read(p)
		}
		var h [4]byte
		if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
			return 0, err
		}
		c.seen++
		c.left, c.padding = int(binary.BigEndian.Uint16(h[:])), int(binary.BigEndian.Uint16(h[2:]))
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

var errMuxUDP = errors.New("multiplexing: UDP/443 is refused, so that programs use TCP")

// MultiplexCool is the multiplexing of Xray for VLESS ("multiplex"): mux.cool. TCP and UDP may have connections of their own.
type MultiplexCool struct {
	Concurrency    int    // streams in one connection; 0: none for TCP
	UDPConcurrency int    // 0: UDP goes together with TCP
	UDP443         string // reject by default, allow, skip: past the multiplexer
}

// Pools makes what the options say. direct has to do the rest itself.
func (m MultiplexCool) Pools(open func(context.Context) (net.Conn, error)) (*CoolPools, error) {
	if m.Concurrency < 0 || m.UDPConcurrency < 0 {
		return nil, errors.New("multiplexing: a negative number of streams")
	}
	switch m.UDP443 {
	case "", "reject", "allow", "skip":
	default:
		return nil, fmt.Errorf("multiplexing: unknown rule %q for UDP/443", m.UDP443)
	}
	p := &CoolPools{udp443: m.UDP443}
	if m.Concurrency > 0 {
		p.tcp = mux.NewPool(open, m.Concurrency)
	}
	if m.UDPConcurrency > 0 {
		p.udp = mux.NewPool(open, m.UDPConcurrency)
	}
	return p, nil
}

type CoolPools struct {
	tcp, udp *mux.Pool
	udp443   string
}

// TCP is nil if connections go one by one.
func (p *CoolPools) TCP() *mux.Pool { return p.tcp }

// UDP is nil if the packets for this target go past the pools.
func (p *CoolPools) UDP(to uni.Target) (*mux.Pool, error) {
	pool := p.udp
	if pool == nil {
		pool = p.tcp
	}
	if pool != nil && to.Port == 443 {
		switch p.udp443 {
		case "", "reject":
			return nil, errMuxUDP
		case "skip":
			return nil, nil
		}
	}
	return pool, nil
}

func (p *CoolPools) Reset() {
	for _, x := range []*mux.Pool{p.tcp, p.udp} {
		if x != nil {
			x.Reset()
		}
	}
}

func (p *CoolPools) Close() {
	for _, x := range []*mux.Pool{p.tcp, p.udp} {
		if x != nil {
			x.Close()
		}
	}
}
