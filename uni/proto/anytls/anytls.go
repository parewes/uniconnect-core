// Package anytls is the AnyTLS client (https://github.com/anytls, the protocol by its authors): one stream at a time in a
// TLS connection that is used again afterwards, with the first records padded by a scheme the server may replace.
package anytls

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/mux"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

type Config struct {
	Server   uni.Target
	Password string
	Stream   stream.Config // with TLS

	IdleTimeout time.Duration // how long an unused connection is kept, 30 s by default
	MinIdle     int           // this many are kept anyway
}

const (
	cmdWaste          = 0
	cmdSYN            = 1
	cmdPSH            = 2
	cmdFIN            = 3
	cmdSettings       = 4
	cmdAlert          = 5
	cmdUpdatePadding  = 6
	cmdSYNACK         = 7
	cmdHeartRequest   = 8
	cmdHeartResponse  = 9
	cmdServerSettings = 10

	header     = 1 + 4 + 2
	maxData    = 0xffff
	ackTimeout = 3 * time.Second

	closeTimeout = 5 * time.Second
)

// ---------- padding ----------

// scheme says how to cut and pad the first writes of a connection: "2=400-500,c,500-1000" is a record of 400–500 bytes,
// then, if there is still data (c), one of 500–1000.
type scheme struct {
	md5  string
	stop int
	rows map[int][]item
}

type item struct{ from, to int } // from < 0: the check mark

var defaultScheme = parseScheme([]byte("stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000"))

func parseScheme(raw []byte) *scheme {
	sum := md5.Sum(raw)
	s := &scheme{md5: hex.EncodeToString(sum[:]), stop: -1, rows: map[int][]item{}}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(strings.TrimRight(line, "\r"), "=")
		if !ok {
			continue
		}
		if key == "stop" {
			if n, err := strconv.Atoi(value); err == nil {
				s.stop = n
			}
			continue
		}
		row, err := strconv.Atoi(key)
		if err != nil {
			continue
		}
		for _, part := range strings.Split(value, ",") {
			if part == "c" {
				s.rows[row] = append(s.rows[row], item{from: -1})
				continue
			}
			a, b, _ := strings.Cut(part, "-")
			from, err1 := strconv.Atoi(a)
			to, err2 := strconv.Atoi(b)
			if err1 == nil && err2 == nil && from > 0 && to > 0 && max(from, to) <= maxData {
				s.rows[row] = append(s.rows[row], item{min(from, to), max(from, to)})
			}
		}
	}
	if s.stop < 0 {
		return nil
	}
	return s
}

func (i item) pick() int {
	if i.to <= i.from {
		return i.from
	}
	return i.from + rand.IntN(i.to-i.from)
}

func frame(b []byte, cmd byte, id uint32, data []byte) []byte {
	b = binary.BigEndian.AppendUint32(append(b, cmd), id)
	return append(binary.BigEndian.AppendUint16(b, uint16(len(data))), data...)
}

func waste(b []byte, size int) []byte { return frame(b, cmdWaste, 0, make([]byte, size)) }

// ---------- client ----------

type client struct {
	c      Config
	key    [32]byte
	stream *stream.Stream
	scheme atomic.Pointer[scheme]

	mu     sync.Mutex
	all    map[*session]struct{}
	idle   []*session // the last one was used most recently
	sweep  *time.Timer
	closed bool
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	if c.Password == "" {
		return nil, errors.New("anytls: empty password")
	}
	if c.Stream.TLS == nil {
		return nil, errors.New("anytls: TLS is required")
	}
	s, err := stream.New(c.Stream, via, c.Server)
	if err != nil {
		return nil, fmt.Errorf("anytls: %w", err)
	}
	if c.IdleTimeout < 5*time.Second {
		c.IdleTimeout = 30 * time.Second
	}
	a := &client{c: c, key: sha256.Sum256([]byte(c.Password)), stream: s, all: map[*session]struct{}{}}
	a.scheme.Store(defaultScheme)
	return a, nil
}

func (a *client) connect(ctx context.Context) (*session, error) {
	conn, err := a.stream.Dial(ctx)
	if err != nil {
		return nil, err
	}
	p := a.scheme.Load()
	padding := 0
	if row := p.rows[0]; len(row) > 0 && row[0].from > 0 {
		padding = row[0].pick()
	}
	b := binary.BigEndian.AppendUint16(append([]byte(nil), a.key[:]...), uint16(padding))
	if _, err := conn.Write(append(b, make([]byte, padding)...)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	s := &session{a: a, conn: conn, scheme: p, padding: true, done: make(chan struct{})}
	s.held = frame(nil, cmdSettings, 0, []byte("v=2\nclient=uniconnect\npadding-md5="+p.md5)) // goes with the first stream
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	a.all[s] = struct{}{}
	go s.receive()
	return s, nil
}

func (a *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	addr, err := wire.AppendHostPort(nil, wire.Socks, to)
	if err != nil {
		return nil, err
	}
	for {
		s := a.take()
		used := s != nil
		if !used {
			if s, err = a.connect(ctx); err != nil {
				return nil, err
			}
		}
		c, err := s.open(addr)
		if err == nil {
			return c, nil
		}
		s.close(err)
		if !used { // an old connection may have died unnoticed: try the next one, then a new one
			return nil, err
		}
	}
}

func (a *client) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	c, err := a.DialTCP(ctx, mux.UoTTarget)
	if err != nil {
		return nil, err
	}
	pc, err := mux.NewUoT(c, first)
	if err != nil {
		_ = c.Close()
	}
	return pc, err
}

func (a *client) take() *session {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n := len(a.idle); n > 0 {
		s := a.idle[n-1]
		a.idle = a.idle[:n-1]
		return s
	}
	return nil
}

// put keeps the connection for the next stream.
func (a *client) put(s *session) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, alive := a.all[s]; !alive || a.closed {
		return
	}
	s.since = time.Now()
	a.idle = append(a.idle, s)
	if a.sweep == nil {
		a.sweep = time.AfterFunc(a.c.IdleTimeout, a.clean)
	}
}

func (a *client) clean() {
	var old []*session
	a.mu.Lock()
	// the oldest are in front
	for len(a.idle) > a.c.MinIdle && time.Since(a.idle[0].since) >= a.c.IdleTimeout {
		old = append(old, a.idle[0])
		a.idle = a.idle[1:]
	}
	if a.sweep = nil; len(a.idle) > a.c.MinIdle && !a.closed {
		a.sweep = time.AfterFunc(max(time.Second, a.c.IdleTimeout-time.Since(a.idle[0].since)), a.clean)
	}
	a.mu.Unlock()
	for _, s := range old {
		s.close(net.ErrClosed)
	}
}

func (a *client) forget(s *session) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.all, s)
	for i, x := range a.idle {
		if x == s {
			a.idle = append(a.idle[:i:i], a.idle[i+1:]...)
			break
		}
	}
}

func (a *client) Close() error {
	a.mu.Lock()
	a.closed = true
	if a.sweep != nil {
		a.sweep.Stop()
	}
	all := make([]*session, 0, len(a.all))
	for s := range a.all {
		all = append(all, s)
	}
	a.mu.Unlock()
	for _, s := range all {
		s.close(net.ErrClosed)
	}
	a.stream.Close()
	return nil
}

// ---------- session ----------

type session struct {
	a     *client
	conn  net.Conn
	since time.Time // under a.mu

	wmu     sync.Mutex
	held    []byte // waits for the next write
	scheme  *scheme
	padding bool
	writes  int

	mu      sync.Mutex
	last    uint32
	current *streamConn
	server2 bool // the server speaks version 2: it confirms streams
	ack     *time.Timer
	err     error
	done    chan struct{}
}

func (s *session) close(err error) {
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		return
	}
	s.err = err
	close(s.done)
	c := s.current
	s.current = nil
	if s.ack != nil {
		s.ack.Stop()
	}
	s.mu.Unlock()
	s.a.forget(s)
	_ = s.conn.Close()
	if c != nil {
		c.end(err)
	}
}

func (s *session) open(addr []byte) (net.Conn, error) {
	s.mu.Lock()
	if s.err != nil {
		defer s.mu.Unlock()
		return nil, s.err
	}
	s.last++
	c := &streamConn{s: s, id: s.last, in: make(chan []byte), over: make(chan struct{})}
	s.current = c
	if s.last >= 2 && s.server2 { // the connection has been idle: find out quickly if it is dead
		if s.ack != nil {
			s.ack.Stop()
		}
		s.ack = time.AfterFunc(ackTimeout, func() { s.close(errors.New("anytls: the server does not answer")) })
	}
	s.mu.Unlock()
	b := frame(nil, cmdSYN, c.id, nil)
	return c, s.write(frame(b, cmdPSH, c.id, addr))
}

// write sends frames, cut and padded by the scheme while the connection is young.
func (s *session) write(b []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.held != nil {
		b = append(s.held, b...)
		s.held = nil
	}
	if s.padding {
		if s.writes++; s.writes >= s.scheme.stop {
			s.padding = false
		} else {
			for _, i := range s.scheme.rows[s.writes] {
				if i.from < 0 {
					if len(b) == 0 {
						break
					}
					continue
				}
				size := i.pick()
				record := b
				switch {
				case len(b) > size:
					record, b = b[:size], b[size:]
				case len(b) > 0:
					if n := size - len(b) - header; n > 0 {
						record = waste(append([]byte(nil), b...), n)
					}
					b = nil
				default:
					record = waste(nil, size)
				}
				if _, err := s.conn.Write(record); err != nil {
					return err
				}
			}
			if len(b) == 0 {
				return nil
			}
		}
	}
	_, err := s.conn.Write(b)
	return err
}

func (s *session) receive() { s.close(s.read()) }

func (s *session) read() error {
	buf := make([]byte, maxData)
	for {
		var h [header]byte
		if _, err := io.ReadFull(s.conn, h[:]); err != nil {
			return err
		}
		id, data := binary.BigEndian.Uint32(h[1:]), buf[:binary.BigEndian.Uint16(h[5:])]
		if _, err := io.ReadFull(s.conn, data); err != nil {
			return err
		}
		s.mu.Lock()
		c := s.current
		if c != nil && c.id != id {
			c = nil
		}
		s.mu.Unlock()
		switch h[0] {
		case cmdPSH:
			if c != nil && len(data) > 0 {
				c.push(data)
			}
		case cmdFIN:
			if c != nil {
				s.finish(c, io.EOF)
			}
		case cmdSYNACK:
			s.mu.Lock()
			if s.ack != nil {
				s.ack.Stop()
				s.ack = nil
			}
			s.mu.Unlock()
			if c != nil && len(data) > 0 {
				_ = c.stop(errors.New("anytls: the server could not connect: " + string(data)))
			}
		case cmdUpdatePadding: // for the next connections
			if p := parseScheme(append([]byte(nil), data...)); p != nil {
				s.a.scheme.Store(p)
			}
		case cmdServerSettings:
			for _, line := range strings.Split(string(data), "\n") {
				if v, ok := strings.CutPrefix(line, "v="); ok {
					n, _ := strconv.Atoi(v)
					s.mu.Lock()
					s.server2 = n >= 2
					s.mu.Unlock()
				}
			}
		case cmdHeartRequest:
			if err := s.write(frame(nil, cmdHeartResponse, id, nil)); err != nil {
				return err
			}
		case cmdAlert:
			return errors.New("anytls: " + string(data))
		}
	}
}

// finish ends the stream when the server has closed it.
func (s *session) finish(c *streamConn, err error) {
	if c.end(err) {
		s.release(c)
	}
}

// release gives the connection back for the next stream.
func (s *session) release(c *streamConn) {
	s.mu.Lock()
	mine := s.current == c
	if mine {
		s.current = nil
	}
	s.mu.Unlock()
	if mine {
		s.a.put(s)
	}
}

// ---------- stream ----------

type streamConn struct {
	s       *session
	id      uint32
	in      chan []byte // unbuffered: a slow reader holds back the server
	pending []byte
	limit   wire.Deadline
	wlimit  wire.Deadline
	once    sync.Once
	over    chan struct{}
	err     error
}

func (c *streamConn) end(err error) (first bool) {
	c.once.Do(func() {
		c.err = err
		close(c.over)
		first = true
	})
	return
}

func (c *streamConn) push(p []byte) {
	select {
	case c.in <- append(make([]byte, 0, len(p)), p...):
	case <-c.over:
	}
}

func (c *streamConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.pending) == 0 {
		select {
		case c.pending = <-c.in:
		case <-c.over:
			return 0, c.err
		case <-c.limit.Wait():
			return 0, os.ErrDeadlineExceeded
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *streamConn) Write(p []byte) (int, error) {
	for sent := 0; ; {
		select {
		case <-c.over:
			if c.err == io.EOF {
				return sent, io.ErrClosedPipe
			}
			return sent, c.err
		case <-c.wlimit.Wait():
			return sent, os.ErrDeadlineExceeded
		default:
		}
		if sent == len(p) {
			return sent, nil
		}
		n := min(len(p)-sent, maxData)
		if err := c.s.write(frame(make([]byte, 0, header+n), cmdPSH, c.id, p[sent:sent+n])); err != nil {
			c.s.close(err)
			return sent, err
		}
		sent += n
	}
}

// stop closes the stream from this side. A server that is gone must not hold up the caller, so the write has a limit; it
// also wakes up a Write that is stuck on the same connection.
func (c *streamConn) stop(err error) error {
	if !c.end(err) {
		return nil
	}
	_ = c.s.conn.SetWriteDeadline(time.Now().Add(closeTimeout))
	if e := c.s.write(frame(nil, cmdFIN, c.id, nil)); e != nil {
		c.s.close(e)
		return e
	}
	_ = c.s.conn.SetWriteDeadline(time.Time{})
	c.s.release(c)
	return nil
}
func (c *streamConn) Close() error                       { return c.stop(net.ErrClosed) }
func (c *streamConn) LocalAddr() net.Addr                { return c.s.conn.LocalAddr() }
func (c *streamConn) RemoteAddr() net.Addr               { return c.s.conn.RemoteAddr() }
func (c *streamConn) SetReadDeadline(t time.Time) error  { c.limit.Set(t); return nil }
func (c *streamConn) SetWriteDeadline(t time.Time) error { c.wlimit.Set(t); return nil }
func (c *streamConn) SetDeadline(t time.Time) error {
	c.limit.Set(t)
	c.wlimit.Set(t)
	return nil
}
