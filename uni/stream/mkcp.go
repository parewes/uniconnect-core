package stream

// mKCP of V2Ray and Xray: a reliable stream in packets of UDP, made to be fast on lines that lose packets. The packets, the
// states and the arithmetic of the windows follow transport/internet/kcp of Xray-core (MPL-2.0). Every connection has a
// socket of its own.

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

// KCP has the options of kcpSettings; zero means the usual value.
type KCP struct {
	MTU    int `json:"mtu,omitempty"`    // 1350
	TTI    int `json:"tti,omitempty"`    // milliseconds between two looks at what is lost, 50
	Up     int `json:"up,omitempty"`     // megabytes per second, 5
	Down   int `json:"down,omitempty"`   // 20
	Times  int `json:"times,omitempty"`  // the window for sending is so many times bigger, 1
	Buffer int `json:"buffer,omitempty"` // bytes that wait for an acknowledgement, 2 MB
	// Masks hide what the packets are. The first is next to the data, the last is what everybody sees.
	Masks []KCPMask `json:"masks,omitempty"`
}

func (k *KCP) normalize() error {
	for _, x := range []struct {
		v   *int
		def int
	}{{&k.MTU, 1350}, {&k.TTI, 50}, {&k.Up, 5}, {&k.Down, 20}, {&k.Times, 1}, {&k.Buffer, 2 << 20}} {
		if *x.v == 0 {
			*x.v = x.def
		}
	}
	switch {
	case k.MTU < 100 || k.MTU > 4000:
		return errors.New("mkcp: the mtu must be between 100 and 4000")
	case k.TTI < 10 || k.TTI > 1000:
		return errors.New("mkcp: the tti must be between 10 and 1000")
	case k.Up < 0 || k.Down < 0 || k.Times < 1 || k.Buffer < k.MTU:
		return errors.New("mkcp: bad size of a window")
	}
	return nil
}

// window is how many packets may be on the way at such a speed.
func (k *KCP) window(speed int) uint32 {
	return uint32(max(8, speed<<20/k.MTU/(1000/k.TTI)))
}

const (
	kcpAck  = 0
	kcpData = 1
	kcpEnd  = 2
	kcpPing = 3

	kcpClosing = 1 // an option: whoever sends it has closed its side

	kcpHeader  = 18
	kcpNumbers = 128 // in one acknowledgement
	kcpSilence = 30000
	kcpFar     = 0x7fffffff // numbers go around: farther than this is behind
)

type kcpState int

const (
	kcpActive     kcpState = iota
	kcpLeaving             // closed here, the rest is still being sent
	kcpLeft                // closed there
	kcpEnding              // nothing more to send, the other side is told so
	kcpPeerEnding          // the other side has said so
	kcpOver
)

type kcpSegment struct {
	number uint32
	data   []byte
	due    uint32
	sent   uint32 // times
}

type kcpReceived struct{ number, stamp, next uint32 }

type kcpConn struct {
	pc     uni.PacketConn
	server uni.Target
	o      KCP
	masks  []kcpMask
	id     uint16
	start  time.Time

	wake               chan struct{} // for run
	readable, writable chan struct{}
	over               chan struct{}
	readBy, writeBy    wire.Deadline

	mu        sync.Mutex
	state     kcpState
	since     uint32 // of the state
	heard     uint32
	pinged    uint32
	out       [][]byte // packets to send as soon as the lock is free
	srtt      uint32
	variation uint32
	rto       uint32
	rtoAt     uint32

	// what comes
	waiting  map[uint32][]byte
	next     uint32
	acks     []kcpReceived
	acksNew  bool
	leftover []byte

	// what goes
	queue      []*kcpSegment
	first      uint32 // the oldest without an acknowledgement
	last       uint32 // the number of the next segment
	allowed    uint32 // the other side takes numbers below this one
	control    uint32
	flying     uint32
	firstMoved bool
}

var kcpID atomic.Uint32

func init() { kcpID.Store(rand.Uint32()) }

func (s *Stream) mkcp(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	masks, err := kcpMasks(s.cfg.KCP.Masks)
	if err != nil {
		return nil, err
	}
	pc, err := s.via.ListenUDP(ctx, s.server)
	if err != nil {
		return nil, err
	}
	c := newKCP(pc, s.server, s.cfg.KCP, masks, uint16(kcpID.Add(1)))
	if s.cfg.TLS == nil {
		return c, nil
	}
	return s.cfg.TLS.Client(ctx, c)
}

func newKCP(pc uni.PacketConn, server uni.Target, o KCP, masks []kcpMask, id uint16) *kcpConn {
	c := &kcpConn{pc: pc, server: server, o: o, masks: masks, id: id, start: time.Now(),
		wake: make(chan struct{}, 1), readable: make(chan struct{}, 1), writable: make(chan struct{}, 1), over: make(chan struct{}),
		rto: 100, waiting: map[uint32][]byte{}, allowed: 32, control: o.window(o.Up)}
	go c.run()
	go c.receive()
	return c
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (c *kcpConn) now() uint32 { return uint32(time.Since(c.start) / time.Millisecond) }

func (c *kcpConn) turn(s kcpState) {
	c.state, c.since = s, c.now()
	if s == kcpLeft || s >= kcpEnding { // nobody needs what has not been sent
		c.queue, c.first = nil, c.last
	}
	signal(c.readable)
	signal(c.writable)
	signal(c.wake)
}

// ---------- the clock ----------

// run looks at the connection every tti while there is something to send again or to acknowledge, and now and then otherwise.
func (c *kcpConn) run() {
	tti := time.Duration(c.o.TTI) * time.Millisecond
	timer := time.NewTimer(0)
	defer timer.Stop()
	var looked time.Time
	for {
		select {
		case <-timer.C:
		case <-c.wake:
			if left := tti - time.Since(looked); left > 0 {
				timer.Reset(left)
				continue
			}
		}
		looked = time.Now()
		c.mu.Lock()
		c.flush(c.now())
		out := c.out
		c.out = nil
		state, busy := c.state, len(c.queue) > 0 || len(c.acks) > 0
		c.mu.Unlock()
		for _, b := range out {
			_, _ = c.pc.WriteTo(b, c.server) // what is lost is sent again
		}
		switch {
		case state == kcpOver:
			_ = c.pc.Close()
			close(c.over)
			return
		case busy && state != kcpEnding:
			timer.Reset(tti)
		case state == kcpActive || state == kcpLeft:
			timer.Reset(3 * time.Second)
		default:
			timer.Reset(time.Second)
		}
	}
}

func (c *kcpConn) flush(now uint32) {
	if now-c.heard >= kcpSilence {
		switch c.state {
		case kcpActive:
			c.turn(kcpLeaving)
		case kcpLeft:
			c.turn(kcpEnding)
		}
	}
	if c.state == kcpLeaving && (len(c.queue) == 0 || now-c.since > 15000) {
		c.turn(kcpEnding)
	}
	if c.state == kcpPeerEnding && now-c.since > 4000 {
		c.turn(kcpEnding)
	}
	switch c.state {
	case kcpOver:
		return
	case kcpEnding:
		c.ping(now, kcpEnd)
		if now-c.since > 8000 {
			c.turn(kcpOver)
		}
		return
	}
	c.acknowledge(now)
	c.transmit(now)
	if now-c.pinged >= 3000 {
		c.ping(now, kcpPing)
	}
}

func (c *kcpConn) packet(command byte, size int) []byte {
	b := binary.BigEndian.AppendUint16(make([]byte, 0, size), c.id)
	option := byte(0)
	if c.state == kcpLeaving {
		option = kcpClosing
	}
	return append(b, command, option)
}

func (c *kcpConn) send(b []byte) {
	for _, m := range c.masks {
		b = m.seal(b)
	}
	c.out = append(c.out, b)
}

func (c *kcpConn) ping(now uint32, command byte) {
	b := binary.BigEndian.AppendUint32(c.packet(command, 16), c.first)
	b = binary.BigEndian.AppendUint32(b, c.next)
	c.send(binary.BigEndian.AppendUint32(b, c.rto))
	c.pinged = now
}

// acknowledge tells what has come. A number is repeated until the other side shows that it knows.
func (c *kcpConn) acknowledge(now uint32) {
	most := min(kcpNumbers, max(1, (c.o.MTU-17)/4))
	var numbers, later []uint32
	stamp := uint32(0)
	write := func() {
		b := binary.BigEndian.AppendUint32(c.packet(kcpAck, 17+4*len(numbers)), c.next+c.o.window(c.o.Down))
		b = binary.BigEndian.AppendUint32(b, c.next)
		b = append(binary.BigEndian.AppendUint32(b, stamp), byte(len(numbers)))
		for _, n := range numbers {
			b = binary.BigEndian.AppendUint32(b, n)
		}
		c.send(b)
		numbers, stamp, c.acksNew = nil, 0, false
	}
	for i := range c.acks {
		a := &c.acks[i]
		if a.next > now {
			if len(later) < kcpNumbers {
				later = append(later, a.number)
			}
			continue
		}
		numbers = append(numbers, a.number)
		if a.stamp-stamp < kcpFar {
			stamp = a.stamp
		}
		if a.next = now + max(20, c.rto/2); len(numbers) == most {
			write()
		}
	}
	if c.acksNew || len(numbers) > 0 {
		numbers = append(numbers, later[:min(len(later), most-len(numbers))]...)
		write()
	}
}

func (c *kcpConn) transmit(now uint32) {
	moved := c.firstMoved
	c.firstMoved = false
	if len(c.queue) == 0 {
		if moved {
			c.ping(now, kcpPing)
		}
		return
	}
	window := min(c.o.window(c.o.Up), c.allowed-c.first, c.control) * uint32(c.o.Times)
	var sent, lost uint32
	for _, s := range c.queue {
		if now-s.due >= kcpFar { // not yet
			continue
		}
		if s.sent == 0 {
			c.flying++
		} else {
			lost++
		}
		s.due = now + c.rto
		s.sent++
		b := binary.BigEndian.AppendUint32(c.packet(kcpData, kcpHeader+len(s.data)), now)
		b = binary.BigEndian.AppendUint32(b, s.number)
		b = binary.BigEndian.AppendUint32(b, c.first)
		c.send(append(binary.BigEndian.AppendUint16(b, uint16(len(s.data))), s.data...))
		if sent++; sent >= window {
			break
		}
	}
	if sent > 0 && c.flying > 0 && c.rto > 0 {
		switch rate := lost * 100 / c.flying; {
		case rate >= 15:
			c.control = 3 * c.control / 4
		case rate <= 5:
			c.control += c.control / 4
		}
		c.control = min(max(c.control, 16), c.o.window(c.o.Up))
	}
}

// ---------- what comes ----------

func (c *kcpConn) receive() {
	b := make([]byte, 4096)
	for {
		n, _, err := c.pc.ReadFrom(b)
		if err != nil {
			c.mu.Lock()
			if c.state != kcpOver { // the socket is dead
				c.turn(kcpOver)
			}
			c.mu.Unlock()
			return
		}
		p := b[:n]
		for i := len(c.masks) - 1; i >= 0 && p != nil; i-- {
			p = c.masks[i].open(p)
		}
		if p == nil {
			continue
		}
		c.mu.Lock()
		c.input(p)
		c.mu.Unlock()
	}
}

func (c *kcpConn) input(p []byte) {
	now := c.now()
	c.heard = now
	u32 := func(i int) uint32 { return binary.BigEndian.Uint32(p[i:]) }
	for len(p) >= 4 {
		if binary.BigEndian.Uint16(p) != c.id {
			return
		}
		command, option := p[2], p[3]
		p = p[4:]
		if option&kcpClosing != 0 {
			switch c.state {
			case kcpLeaving:
				c.turn(kcpEnding)
			case kcpActive:
				c.turn(kcpLeft)
			}
		}
		switch command {
		case kcpData:
			if len(p) < 14 {
				return
			}
			stamp, number, first, size := u32(0), u32(4), u32(8), int(binary.BigEndian.Uint16(p[12:]))
			if len(p) < 14+size {
				return
			}
			data := p[14 : 14+size]
			p = p[14+size:]
			if number-c.next >= c.o.window(c.o.Down) {
				// behind, and so known already; or too far ahead. The number behind has to be acknowledged all the same: the
				// answer about it was lost. "next" in any acknowledgement does that.
				c.acksNew = c.acksNew || c.next-number < kcpFar
				signal(c.wake)
				continue
			}
			c.known(first)
			c.acks, c.acksNew = append(c.acks, kcpReceived{number: number, stamp: stamp}), true
			if _, ok := c.waiting[number]; !ok {
				c.waiting[number] = slices.Clone(data)
			}
			if _, ok := c.waiting[c.next]; ok {
				signal(c.readable)
			}
		case kcpAck:
			if len(p) < 13 {
				return
			}
			allowed, next, stamp, count := u32(0), u32(4), u32(8), int(p[12])
			if len(p) < 13+4*count {
				return
			}
			numbers := make([]uint32, count)
			for i := range numbers {
				numbers[i] = u32(13 + 4*i)
			}
			p = p[13+4*count:]
			c.acknowledged(now, allowed, next, stamp, numbers)
			signal(c.writable)
		default:
			if len(p) < 12 {
				return
			}
			first, next, rto := u32(0), u32(4), u32(8)
			p = p[12:]
			if command == kcpEnd {
				switch c.state {
				case kcpActive, kcpLeft:
					c.turn(kcpPeerEnding)
				case kcpLeaving:
					c.turn(kcpEnding)
				case kcpEnding:
					c.turn(kcpOver)
				}
			}
			c.forget(next)
			c.known(first)
			if now-c.rtoAt >= 3000 {
				c.rtoAt, c.rto = now, rto
			}
			signal(c.writable)
		}
		signal(c.wake)
	}
}

// known: the other side has the acknowledgements of everything before first.
func (c *kcpConn) known(first uint32) {
	n := len(c.acks)
	c.acks = slices.DeleteFunc(c.acks, func(a kcpReceived) bool { return a.number < first })
	c.acksNew = c.acksNew || len(c.acks) < n
}

// forget: the other side has everything before next.
func (c *kcpConn) forget(next uint32) {
	i := 0
	for i < len(c.queue) && c.queue[i].number < next {
		i++
	}
	c.queue = slices.Delete(c.queue, 0, i)
	c.oldest()
}

func (c *kcpConn) oldest() {
	first := c.last
	if len(c.queue) > 0 {
		first = c.queue[0].number
	}
	c.firstMoved = c.firstMoved || first != c.first
	c.first = first
}

func (c *kcpConn) acknowledged(now, allowed, next, stamp uint32, numbers []uint32) {
	c.allowed = max(c.allowed, allowed)
	c.forget(next)
	var most uint32
	removed := false
	for _, n := range numbers {
		gone := false
		if n-c.first <= kcpFar && n-c.last >= kcpFar {
			if i, ok := slices.BinarySearchFunc(c.queue, n, func(s *kcpSegment, n uint32) int { return cmp.Compare(s.number, n) }); ok {
				c.queue, gone = slices.Delete(c.queue, i, i+1), true
				if c.flying > 0 {
					c.flying--
				}
				c.oldest()
			}
		}
		if most < n {
			most, removed = n, gone
		}
	}
	if !removed {
		return
	}
	for _, s := range c.queue { // what was sent before it is probably lost
		if s.number == most || most-s.number > kcpFar {
			break
		}
		if s.sent > 0 && s.due > c.rto/3 {
			s.due -= c.rto / 3
		}
	}
	if rtt := now - stamp; rtt < 10000 {
		c.measured(rtt, now)
	}
}

// measured is RFC 6298, with the tti as the least time.
func (c *kcpConn) measured(rtt, now uint32) {
	least := uint32(c.o.TTI)
	if c.srtt == 0 {
		c.srtt, c.variation = rtt, rtt/2
	} else {
		c.variation = (3*c.variation + max(rtt, c.srtt) - min(rtt, c.srtt)) / 4
		c.srtt = max((7*c.srtt+rtt)/8, least)
	}
	rto := c.srtt + c.variation
	if least < 4*c.variation {
		rto = c.srtt + 4*c.variation
	}
	c.rto, c.rtoAt = min(rto, 10000)*5/4, now
}

// ---------- net.Conn ----------

func (c *kcpConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		c.mu.Lock()
		if len(c.leftover) == 0 && c.state != kcpLeaving {
			for { // empty segments may come
				b, ok := c.waiting[c.next]
				if !ok {
					break
				}
				delete(c.waiting, c.next)
				c.next++
				signal(c.wake)
				if len(b) > 0 {
					c.leftover = b
					break
				}
			}
		}
		n := copy(p, c.leftover)
		c.leftover = c.leftover[n:]
		state := c.state
		c.mu.Unlock()
		switch {
		case n > 0:
			return n, nil
		case state == kcpLeaving:
			return 0, net.ErrClosed
		case state >= kcpEnding:
			return 0, io.EOF
		}
		select {
		case <-c.readable:
		case <-c.readBy.Wait():
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (c *kcpConn) Write(p []byte) (int, error) {
	most := c.o.MTU - kcpHeader
	sent := 0
	for {
		c.mu.Lock()
		if c.state != kcpActive {
			c.mu.Unlock()
			return sent, io.ErrClosedPipe
		}
		for sent < len(p) && len(c.queue) <= c.o.Buffer/c.o.MTU {
			n := min(len(p)-sent, most)
			c.queue = append(c.queue, &kcpSegment{number: c.last, data: slices.Clone(p[sent : sent+n])})
			c.last++
			sent += n
		}
		c.mu.Unlock()
		signal(c.wake)
		if sent == len(p) {
			return sent, nil
		}
		select {
		case <-c.writable:
		case <-c.writeBy.Wait():
			return sent, os.ErrDeadlineExceeded
		}
	}
}

// Close does not wait for the rest to be sent.
func (c *kcpConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch c.state {
	case kcpActive:
		c.turn(kcpLeaving)
	case kcpLeft:
		c.turn(kcpEnding)
	case kcpPeerEnding:
		c.turn(kcpOver)
	}
	return nil
}

func (c *kcpConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4zero} }
func (c *kcpConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: c.server.IP.AsSlice(), Port: int(c.server.Port)}
}

func (c *kcpConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *kcpConn) SetReadDeadline(t time.Time) error {
	c.readBy.Set(t)
	return nil
}

func (c *kcpConn) SetWriteDeadline(t time.Time) error {
	c.writeBy.Set(t)
	return nil
}
