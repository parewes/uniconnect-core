package openvpn

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

// The control channel: TLS needs a stream, and what carries it may lose packets. Every packet has a number and is sent again
// until the other side has confirmed it.

const (
	opSoftReset    = 3
	opControl      = 4
	opAck          = 5
	opData1        = 6
	opResetClient2 = 7
	opResetServer2 = 8
	opData2        = 9
	opResetClient3 = 10

	mostUnconfirmed = 6
	controlPiece    = 1100
	firstRepeat     = time.Second
	mostRepeat      = 8 * time.Second
	giveUp          = 40 * time.Second
	mostAcks        = 4
	mostAhead       = 32 // packets that have come before their turn
)

var errSilent = errors.New("the server does not answer")

type unconfirmed struct {
	op          byte
	body        []byte
	first, last time.Time
	wait        time.Duration
}

// channel is the control channel of one key. It is a net.Conn for TLS.
type channel struct {
	s  *session
	id byte

	mu       sync.Mutex
	changed  *sync.Cond
	out      map[uint32]*unconfirmed
	nextOut  uint32
	in       map[uint32][]byte
	nextIn   uint32
	ready    []byte // in order, not read yet
	acks     []uint32
	err      error
	deadline time.Time
	timer    *time.Timer
	answered bool // the server has sent its reset
}

func newChannel(s *session, id byte) *channel {
	c := &channel{s: s, id: id, out: map[uint32]*unconfirmed{}, in: map[uint32][]byte{}}
	c.changed = sync.NewCond(&c.mu)
	return c
}

// send puts a packet into the window; it waits while the window is full.
func (c *channel) send(op byte, body []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.out) >= mostUnconfirmed && c.err == nil && !c.late() {
		c.changed.Wait()
	}
	if c.err != nil {
		return c.err
	}
	if c.late() {
		return os.ErrDeadlineExceeded
	}
	now := time.Now()
	c.out[c.nextOut] = &unconfirmed{op: op, body: body, first: now, last: now, wait: firstRepeat}
	n := c.nextOut
	c.nextOut++
	c.write(op, n, body)
	return nil
}

// write sends a packet with the confirmations that are due; under mu.
func (c *channel) write(op byte, n uint32, body []byte) {
	acks := c.acks[:min(len(c.acks), mostAcks)]
	c.acks = c.acks[len(acks):]
	b := []byte{byte(len(acks))}
	for _, a := range acks {
		b = binary.BigEndian.AppendUint32(b, a)
	}
	if len(acks) > 0 {
		b = append(b, c.s.remote[:]...)
	}
	if op != opAck {
		b = append(binary.BigEndian.AppendUint32(b, n), body...)
	}
	c.s.sendControl(op, c.id, b)
}

// tick sends again what has not been confirmed.
func (c *channel) tick(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return
	}
	for n, p := range c.out {
		if now.Sub(p.first) > giveUp {
			c.fail(errSilent)
			return
		}
		if now.Sub(p.last) >= p.wait {
			p.last, p.wait = now, min(2*p.wait, mostRepeat)
			c.write(p.op, n, p.body)
		}
	}
}

func (c *channel) fail(err error) {
	if c.err == nil {
		c.err = err
		c.changed.Broadcast()
	}
}

func (c *channel) end(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fail(err)
}

// take gets the inside of a packet: what follows the session of the server.
func (c *channel) take(op byte, b []byte) {
	if len(b) < 1 {
		return
	}
	count := int(b[0])
	b = b[1:]
	if count > 0 {
		if len(b) < 4*count+8 || [8]byte(b[4*count:]) != c.s.local {
			return // about another session
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range count {
		delete(c.out, binary.BigEndian.Uint32(b[4*i:]))
	}
	if count > 0 {
		b = b[4*count+8:]
		c.changed.Broadcast()
	}
	if op == opAck || len(b) < 4 {
		return
	}
	n, body := binary.BigEndian.Uint32(b), b[4:]
	if n >= c.nextIn+mostAhead {
		return // it will come again
	}
	c.acks = append(c.acks, n)
	if op == opResetServer2 || op == opSoftReset {
		c.answered = true
		body = nil
	}
	if _, twice := c.in[n]; n >= c.nextIn && !twice {
		c.in[n] = append([]byte{}, body...)
		for {
			next, ok := c.in[c.nextIn]
			if !ok {
				break
			}
			delete(c.in, c.nextIn)
			c.nextIn++
			c.ready = append(c.ready, next...)
		}
		c.changed.Broadcast()
	}
	for len(c.acks) > 0 {
		c.write(opAck, 0, nil)
	}
}

// greeted waits until the server has answered with its reset.
func (c *channel) greeted() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for !c.answered && c.err == nil && !c.late() {
		c.changed.Wait()
	}
	if !c.answered && c.err == nil {
		return errSilent
	}
	return c.err
}

func (c *channel) late() bool { return !c.deadline.IsZero() && !time.Now().Before(c.deadline) }

func (c *channel) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.ready) == 0 {
		if c.err != nil {
			return 0, c.err
		}
		if c.late() {
			return 0, os.ErrDeadlineExceeded
		}
		c.changed.Wait()
	}
	n := copy(b, c.ready)
	c.ready = c.ready[n:]
	return n, nil
}

func (c *channel) Write(b []byte) (int, error) {
	for sent := 0; sent < len(b); {
		piece := b[sent:min(len(b), sent+controlPiece)]
		if err := c.send(opControl, append([]byte{}, piece...)); err != nil {
			return sent, err
		}
		sent += len(piece)
	}
	return len(b), nil
}

func (c *channel) Close() error {
	c.end(net.ErrClosed)
	return nil
}

func (c *channel) LocalAddr() net.Addr  { return &net.UDPAddr{} }
func (c *channel) RemoteAddr() net.Addr { return &net.UDPAddr{} }

func (c *channel) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	if c.timer != nil {
		c.timer.Stop()
	}
	if !t.IsZero() {
		c.timer = time.AfterFunc(time.Until(t)+time.Millisecond, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.changed.Broadcast()
		})
	}
	c.changed.Broadcast()
	return nil
}

func (c *channel) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *channel) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }
