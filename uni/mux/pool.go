package mux

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

// Pool is mux.cool with many streams: the "multiplex" of VLESS in Xray. The frames are described in frame.go of
// proxy/vless/multiplex there (MPL-2.0).
type Pool struct {
	open func(context.Context) (net.Conn, error) // a connection with the command "mux"
	most int                                     // streams at once in one connection

	mu      sync.Mutex
	lines   []*line
	opening chan struct{} // closed when the connection that is being opened is there, or is not
	closed  bool
}

const (
	poolUses  = 1024             // streams in one connection during its life
	poolIdle  = 16 * time.Second // a connection without streams is closed after that
	poolWait  = 100 * time.Millisecond
	streamMax = 256 << 10 // that much of a stream waits for the program; then the whole connection waits
	frameMax  = 8 << 10

	networkTCP = 1
)

func NewPool(open func(context.Context) (net.Conn, error), concurrency int) *Pool {
	return &Pool{open: open, most: concurrency}
}

// line is one connection to the server.
type line struct {
	p    *Pool
	conn net.Conn
	w    sync.Mutex // of the writer

	mu      sync.Mutex
	streams map[uint16]*stream
	used    int
	idle    *time.Timer
	err     error // the connection is over
}

func (p *Pool) take(ctx context.Context, to uni.Target, udp bool) (*stream, error) {
	p.mu.Lock()
	for {
		if p.closed {
			p.mu.Unlock()
			return nil, net.ErrClosed
		}
		for _, l := range p.lines {
			if s := l.admit(to, udp); s != nil {
				p.mu.Unlock()
				return s, nil
			}
		}
		if p.opening == nil {
			break
		}
		wait := p.opening
		p.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
		p.mu.Lock()
	}
	opening := make(chan struct{})
	p.opening = opening
	p.mu.Unlock()

	c, err := p.open(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.opening = nil
	close(opening)
	if err != nil {
		return nil, err
	}
	if p.closed {
		_ = c.Close()
		return nil, net.ErrClosed
	}
	l := &line{p: p, conn: c, streams: map[uint16]*stream{}}
	p.lines = append(p.lines, l)
	s := l.admit(to, udp)
	go l.read()
	return s, nil
}

func (l *line) admit(to uni.Target, udp bool) *stream {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil || len(l.streams) >= l.p.most || l.used >= poolUses {
		return nil
	}
	l.used++
	if l.idle != nil {
		l.idle.Stop()
		l.idle = nil
	}
	s := &stream{l: l, id: uint16(l.used), to: to, udp: udp, readable: make(chan struct{}, 1), room: make(chan struct{}, 1), over: make(chan struct{})}
	if udp {
		s.packets = wire.NewQueue(256)
	}
	l.streams[s.id] = s
	return s
}

func (l *line) forget(s *stream) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if delete(l.streams, s.id); len(l.streams) == 0 && l.err == nil && l.idle == nil {
		l.idle = time.AfterFunc(poolIdle, func() { l.end(net.ErrClosed, true) })
	}
}

// fail ends the connection and everything in it.
func (l *line) fail(err error) { l.end(err, false) }

func (l *line) end(err error, onlyIdle bool) {
	l.p.mu.Lock()
	l.mu.Lock()
	if l.err != nil || onlyIdle && len(l.streams) > 0 {
		l.mu.Unlock()
		l.p.mu.Unlock()
		return
	}
	l.p.lines = slices.DeleteFunc(l.p.lines, func(x *line) bool { return x == l })
	l.p.mu.Unlock()
	l.err = err
	streams := l.streams
	l.streams = map[uint16]*stream{}
	if l.idle != nil {
		l.idle.Stop()
	}
	l.mu.Unlock()
	_ = l.conn.Close()
	for _, s := range streams {
		s.finish(err)
	}
}

// send writes whole frames.
func (l *line) send(b []byte) error {
	l.w.Lock()
	defer l.w.Unlock()
	_, err := l.conn.Write(b)
	if err != nil {
		go l.fail(err)
	}
	return err
}

func (l *line) read() {
	err := l.frames(bufio.NewReaderSize(l.conn, 32<<10))
	if err == io.EOF {
		err = io.ErrUnexpectedEOF // for the streams that were still going
	}
	l.fail(err)
}

func (l *line) frames(r *bufio.Reader) error {
	var h [6]byte
	b := make([]byte, 0xffff)
	for {
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return err
		}
		rest := int(binary.BigEndian.Uint16(h[:])) - 4
		if rest < 0 || rest > 508 {
			return errors.New("mux: bad frame")
		}
		id, status, option := binary.BigEndian.Uint16(h[2:]), h[4], h[5]
		l.mu.Lock()
		s := l.streams[id]
		l.mu.Unlock()
		var from uni.Target
		if s != nil {
			from = s.to
		}
		meta := &io.LimitedReader{R: r, N: int64(rest)}
		if status == statusKeep && rest > 0 {
			if _, err := io.ReadFull(meta, h[:1]); err != nil {
				return err
			}
			var err error
			if from, err = wire.ReadPortHost(meta, wire.V2Ray); err != nil {
				return err
			}
		}
		if _, err := io.Copy(io.Discard, meta); err != nil {
			return err
		}
		switch status {
		case statusKeep, statusKeepAlive, statusEnd:
		default:
			return fmt.Errorf("mux: unexpected frame %d", status)
		}
		if option&optionData != 0 {
			if _, err := io.ReadFull(r, h[:2]); err != nil {
				return err
			}
			data := b[:binary.BigEndian.Uint16(h[:])]
			if _, err := io.ReadFull(r, data); err != nil {
				return err
			}
			if s != nil && status == statusKeep {
				s.come(data, from)
			}
		}
		if status == statusEnd && s != nil {
			l.forget(s)
			if option&optionError != 0 {
				s.finish(errors.New("the server could not open the connection, or has lost it"))
			} else {
				s.finish(io.EOF)
			}
		}
	}
}

// stream is one connection of a program, or one socket.
type stream struct {
	l       *line
	id      uint16
	to      uni.Target
	udp     bool
	packets *wire.Queue // udp

	mu       sync.Mutex
	data     []byte
	err      error // what a reader gets when there is no more data
	closed   bool
	readable chan struct{}
	room     chan struct{}
	over     chan struct{} // closed on the end of any kind
	readBy   wire.Deadline

	w       sync.Mutex // of the writer
	opened  bool
	opening *time.Timer
}

func wake(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// come is called by the reader of the connection.
func (s *stream) come(b []byte, from uni.Target) {
	if s.udp {
		s.packets.Push(b, from)
		return
	}
	for {
		s.mu.Lock()
		if s.closed || s.err != nil {
			s.mu.Unlock()
			return
		}
		if len(s.data) < streamMax {
			s.data = append(s.data, b...)
			s.mu.Unlock()
			wake(s.readable)
			return
		}
		s.mu.Unlock()
		select {
		case <-s.room:
		case <-s.over:
			return
		}
	}
}

func (s *stream) finish(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return
	}
	s.err = err
	close(s.over)
	wake(s.readable)
	if s.udp {
		s.packets.Stop(err)
	}
}

func (s *stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		n, err := copy(p, s.data), s.err
		if s.data = s.data[n:]; len(s.data) == 0 {
			s.data = nil
		}
		s.mu.Unlock()
		if n > 0 {
			wake(s.room)
			return n, nil
		}
		if err != nil {
			return 0, err
		}
		select {
		case <-s.readable:
		case <-s.readBy.Wait():
			return 0, os.ErrDeadlineExceeded
		}
	}
}

// frame begins a frame: a new stream with the first of them. Under w.
func (s *stream) frame(b []byte, to uni.Target, data bool) ([]byte, error) {
	at := len(b)
	status, option := byte(statusKeep), byte(0)
	if !s.opened {
		status = statusNew
	}
	if data {
		option = optionData
	}
	b = append(binary.BigEndian.AppendUint16(append(b, 0, 0), s.id), status, option)
	if s.udp || !s.opened {
		network := byte(networkTCP)
		if s.udp {
			network = networkUDP
		}
		var err error
		if b, err = wire.AppendPortHost(append(b, network), wire.V2Ray, to); err != nil {
			return nil, err
		}
	}
	binary.BigEndian.PutUint16(b[at:], uint16(len(b)-at-2))
	s.opened = true
	return b, nil
}

func (s *stream) ended() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.closed:
		return net.ErrClosed
	case s.err == io.EOF:
		return io.ErrClosedPipe
	}
	return s.err
}

func (s *stream) Write(p []byte) (int, error) {
	s.w.Lock()
	defer s.w.Unlock()
	return s.write(p)
}

func (s *stream) write(p []byte) (int, error) {
	if s.opening != nil {
		s.opening.Stop()
	}
	sent := 0
	for sent < len(p) || !s.opened {
		if err := s.ended(); err != nil {
			return sent, err
		}
		b, n := wire.Buffer(4 * (frameMax + 300))[:0], 0
		for i := 0; i < 4 && (sent+n < len(p) || !s.opened); i++ { // others want to write, too: not everything at once
			size := min(len(p)-sent-n, frameMax)
			var err error
			if b, err = s.frame(b, s.to, size > 0); err != nil {
				return sent, err
			}
			if size > 0 {
				b = append(binary.BigEndian.AppendUint16(b, uint16(size)), p[sent+n:sent+n+size]...)
				n += size
			}
		}
		err := s.l.send(b)
		wire.Release(b)
		if err != nil {
			return sent, err
		}
		sent += n
	}
	return sent, nil
}

func (s *stream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	first := s.err == nil
	if first {
		s.err = net.ErrClosed
		close(s.over)
	}
	s.data = nil
	s.mu.Unlock()
	wake(s.readable)
	if s.udp {
		s.packets.Stop(net.ErrClosed)
	}
	s.l.forget(s)
	if !first {
		return nil
	}
	go func() { // a writer may be waiting for the network
		s.w.Lock()
		defer s.w.Unlock()
		if s.opening != nil {
			s.opening.Stop()
		}
		if s.opened {
			_ = s.l.send(append(binary.BigEndian.AppendUint16([]byte{0, 4}, s.id), statusEnd, 0))
		}
	}()
	return nil
}

func (s *stream) LocalAddr() net.Addr  { return s.l.conn.LocalAddr() }
func (s *stream) RemoteAddr() net.Addr { return s.l.conn.RemoteAddr() }

func (s *stream) SetDeadline(t time.Time) error      { return s.SetReadDeadline(t) }
func (s *stream) SetWriteDeadline(_ time.Time) error { return nil }
func (s *stream) SetReadDeadline(t time.Time) error {
	s.readBy.Set(t)
	return nil
}

// DialTCP: the server hears about the stream together with its first data, or a bit later if there is none.
func (p *Pool) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	s, err := p.take(ctx, to, false)
	if err != nil {
		return nil, err
	}
	s.w.Lock()
	defer s.w.Unlock()
	s.opening = time.AfterFunc(poolWait, func() { _, _ = s.Write(nil) })
	return s, nil
}

func (p *Pool) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	s, err := p.take(ctx, first, true)
	if err != nil {
		return nil, err
	}
	return packetStream{s}, nil
}

type packetStream struct{ s *stream }

func (c packetStream) WriteTo(p []byte, to uni.Target) (int, error) {
	if len(p) > 0xffff {
		return 0, errors.New("udp: packet is too big")
	}
	s := c.s
	s.w.Lock()
	defer s.w.Unlock()
	if err := s.ended(); err != nil {
		return 0, err
	}
	b, err := s.frame(make([]byte, 0, len(p)+300), to, true)
	if err != nil {
		return 0, err
	}
	if err := s.l.send(append(binary.BigEndian.AppendUint16(b, uint16(len(p))), p...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c packetStream) ReadFrom(p []byte) (int, uni.Target, error) { return c.s.packets.ReadFrom(p) }
func (c packetStream) SetReadDeadline(t time.Time) error          { return c.s.packets.SetReadDeadline(t) }
func (c packetStream) Close() error                               { return c.s.Close() }

// Reset closes the connections; the next stream opens a new one.
func (p *Pool) Reset() {
	p.mu.Lock()
	lines := slices.Clone(p.lines)
	p.mu.Unlock()
	for _, l := range lines {
		l.fail(net.ErrClosed)
	}
}

func (p *Pool) Close() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.Reset()
}
