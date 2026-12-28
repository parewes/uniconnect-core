// Package quicx is the only QUIC of the engine: dialing over any packet socket, congestion control and what the QUIC
// protocols have in common.
package quicx

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"time"

	"github.com/apernet/quic-go"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/quicx/bbr"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
)

// Options of a connection. Zero values mean the defaults of the library.
type Options struct {
	StreamWindow uint64
	ConnWindow   uint64
	IdleTimeout  time.Duration
	KeepAlive    time.Duration
	Datagrams    bool
	UniStreams   int64 // how many the server may open
	EarlyData    bool  // 0-RTT, if the TLS config has a session cache. Does not work together with Chrome
	Chrome       bool  // a handshake like that of Chrome
}

// Conn is a QUIC connection to a server.
type Conn struct{ *quic.Conn }

// socket is a packet conn of the engine as the QUIC library wants it. The library sees one peer with a constant
// address, whatever happens below (a name instead of an address, port hopping, another proxy).
type socket struct {
	uni.PacketConn
	server uni.Target
	peer   net.Addr
}

func (s *socket) ReadFrom(p []byte) (int, net.Addr, error) {
	n, _, err := s.PacketConn.ReadFrom(p)
	return n, s.peer, err
}

func (s *socket) WriteTo(p []byte, _ net.Addr) (int, error) { return s.PacketConn.WriteTo(p, s.server) }
func (s *socket) LocalAddr() net.Addr                       { return &net.UDPAddr{IP: net.IPv4zero} }
func (s *socket) SetDeadline(t time.Time) error             { return s.SetReadDeadline(t) }
func (s *socket) SetWriteDeadline(time.Time) error          { return nil }
func (s *socket) SetReadBuffer(int) error                   { return nil } // asked for in uni.Direct
func (s *socket) SetWriteBuffer(int) error                  { return nil }

// Socket is a packet conn of the engine for libraries that want one of the standard library: they talk to one server and
// see it under the address peer.
func Socket(pc uni.PacketConn, server uni.Target, peer net.Addr) net.PacketConn {
	return &socket{PacketConn: pc, server: server, peer: peer}
}

func asSocket(pc uni.PacketConn, server uni.Target) (net.PacketConn, net.Addr, error) {
	if s, ok := pc.(uni.Socket); ok { // a real socket: the library can send many packets in one call
		return s.Socket(server)
	}
	peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: int(server.Port)}
	if server.IP.IsValid() {
		peer.IP = server.IP.AsSlice()
	}
	return &socket{PacketConn: pc, server: server, peer: peer}, peer, nil
}

// Open is Dial with the TLS config of the engine: with ECH, if it is there.
func Open(ctx context.Context, pc uni.PacketConn, server uni.Target, c *tlsx.Config, o Options) (*Conn, error) {
	t, err := c.Hidden(ctx)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	x, err := Dial(ctx, pc, server, t, o)
	c.Refused(err)
	return x, err
}

// Dial takes pc over: it is closed together with the connection, or right away on an error.
func Dial(ctx context.Context, pc uni.PacketConn, server uni.Target, t *tls.Config, o Options) (*Conn, error) {
	s, addr, err := asSocket(pc, server)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	cfg := &quic.Config{
		InitialStreamReceiveWindow: o.StreamWindow, MaxStreamReceiveWindow: o.StreamWindow,
		InitialConnectionReceiveWindow: o.ConnWindow, MaxConnectionReceiveWindow: o.ConnWindow,
		MaxIdleTimeout: o.IdleTimeout, KeepAlivePeriod: o.KeepAlive, EnableDatagrams: o.Datagrams,
		MaxIncomingUniStreams: o.UniStreams, ChromeParrot: o.Chrome,
	}
	switch runtime.GOOS {
	case "windows", "linux", "android", "darwin":
	default:
		cfg.DisablePathMTUDiscovery = true // no way to forbid fragmentation there
	}
	tr := &quic.Transport{Conn: s}
	if o.Chrome {
		tr.ConnectionIDGenerator = quic.ZeroLengthConnectionIDGenerator{}
	}
	dial := tr.Dial
	if o.EarlyData {
		dial = tr.DialEarly
	}
	c, err := dial(ctx, addr, t, cfg)
	if err != nil {
		_ = s.Close() // before the transport: it waits for its last read
		_ = tr.Close()
		return nil, err
	}
	context.AfterFunc(c.Context(), func() {
		_ = s.Close()
		_ = tr.Close()
	})
	return &Conn{c}, nil
}

func (c *Conn) Alive() bool  { return c.Context().Err() == nil }
func (c *Conn) Close() error { return c.CloseWithError(0, "") }

// Error turns the ways QUIC says "closed" into the usual ones.
func Error(err error) error {
	var s *quic.StreamError
	if errors.As(err, &s) && s.ErrorCode == 0 {
		return io.EOF
	}
	var a *quic.ApplicationError
	if errors.As(err, &a) && a.ErrorCode == 0 {
		return net.ErrClosed
	}
	return err
}

// Stream opens a stream as a net.Conn. If the server has just refused 0-RTT, the stream is opened after the handshake;
// the streams opened before that are lost and return quic.Err0RTTRejected.
func (c *Conn) Stream(ctx context.Context) (net.Conn, error) {
	s, err := c.OpenStreamSync(ctx)
	if errors.Is(err, quic.Err0RTTRejected) {
		if _, err = c.NextConnection(ctx); err == nil {
			s, err = c.OpenStreamSync(ctx)
		}
	}
	if err != nil {
		return nil, Error(err)
	}
	return &streamConn{Stream: s, c: c}, nil
}

type streamConn struct {
	*quic.Stream
	c *Conn
}

func (s *streamConn) Read(p []byte) (int, error) {
	n, err := s.Stream.Read(p)
	return n, Error(err)
}

func (s *streamConn) Write(p []byte) (int, error) {
	n, err := s.Stream.Write(p)
	return n, Error(err)
}

func (s *streamConn) LocalAddr() net.Addr  { return s.c.LocalAddr() }
func (s *streamConn) RemoteAddr() net.Addr { return s.c.RemoteAddr() }

func (s *streamConn) CloseWrite() error { return s.Stream.Close() }

func (s *streamConn) Close() error {
	s.CancelRead(0)
	err := s.Stream.Close()
	// Close does not wake a Write that waits for the peer to make room, a deadline does. What has been written still goes.
	_ = s.SetWriteDeadline(time.Now())
	return err
}

// ---------- congestion control ----------

// UseBBR: profile is "", "conservative", "standard" or "aggressive".
func (c *Conn) UseBBR(profile string) error {
	p := bbr.ProfileStandard
	if profile != "" {
		var err error
		if p, err = bbr.ParseProfile(profile); err != nil {
			return err
		}
	}
	size := bbr.GetInitialPacketSize(c.RemoteAddr())
	if own := c.InitialPacketSize(); own > 0 {
		size = min(size, own) // more than QUIC starts with would look like a shrinking path
	}
	c.SetCongestionControl(bbr.NewBbrSender(bbr.DefaultClock{}, size, p))
	return nil
}

// UseBrutal sends at a fixed rate, bytes per second, and makes up for the losses.
func (c *Conn) UseBrutal(rate uint64) { c.SetCongestionControl(newBrutal(rate)) }

// ---------- one connection for everybody ----------

// Session is a logged-in connection of a protocol.
type Session interface {
	comparable
	Alive() bool
	Close() error
}

// Shared keeps one session. Whoever comes while it is being opened waits for the same one. A caller that gives up does
// not cancel the dialing: the others, or the next call, will use its result.
type Shared[S Session] struct {
	Open func(ctx context.Context) (S, error)

	mu      sync.Mutex
	current S
	pending *attempt[S]
	closed  bool
}

type attempt[S any] struct {
	done    chan struct{}
	cancel  context.CancelFunc
	session S
	err     error
}

const openTimeout = 20 * time.Second

func (s *Shared[S]) Get(ctx context.Context) (S, error) {
	var none S
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return none, net.ErrClosed
	}
	if s.current != none && s.current.Alive() {
		defer s.mu.Unlock()
		return s.current, nil
	}
	a := s.pending
	if a == nil {
		a = &attempt[S]{done: make(chan struct{})}
		var open context.Context
		open, a.cancel = context.WithTimeout(context.Background(), openTimeout)
		s.pending = a
		go s.open(open, a)
	}
	s.mu.Unlock()
	select {
	case <-a.done:
		return a.session, a.err
	case <-ctx.Done():
		return none, ctx.Err()
	}
}

func (s *Shared[S]) open(ctx context.Context, a *attempt[S]) {
	var none S
	session, err := s.Open(ctx)
	a.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil && s.closed {
		_ = session.Close()
		session, err = none, net.ErrClosed
	}
	a.session, a.err = session, err
	if s.pending = nil; err == nil {
		s.current = session
	}
	close(a.done)
}

func (s *Shared[S]) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.Reset()
	return nil
}

// Reset closes the session, or stops opening it. The next Get opens a new one.
func (s *Shared[S]) Reset() {
	var none S
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != nil {
		s.pending.cancel()
	}
	if s.current != none {
		_ = s.current.Close()
		s.current = none
	}
}
