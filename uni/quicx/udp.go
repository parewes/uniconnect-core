package quicx

import (
	"errors"
	"net"
	"sync"

	"github.com/apernet/quic-go"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

// Hysteria 2 and TUIC carry UDP the same way: packets of many sockets over one connection, cut into pieces when they do
// not fit into a datagram. Only the headers differ.

// Fragment is a packet, or a piece of one.
type Fragment struct {
	Socket       uint32
	Packet       uint16
	Index, Total uint8
	Peer         uni.Target // where to, or where from. TUIC sets it only in the first piece
	Data         []byte
}

const (
	queueSize   = 256
	maxUnjoined = 8 // packets of one socket that may wait for their pieces
)

// Sockets are the UDP sockets of one connection.
type Sockets struct {
	Mask uint32 // bits of a socket number: 0xffff for TUIC
	// Send puts a fragment on the wire.
	Send func(Fragment) error
	// Room is how much data fits next to the header of f, if a datagram takes size bytes.
	Room func(f Fragment, size int) int
	// Closed tells the server that a socket is gone; may be nil.
	Closed func(id uint32)

	mu   sync.Mutex
	next uint32
	open map[uint32]*udpSocket
	err  error // set when the connection is over
}

func (s *Sockets) New() (uni.PacketConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	if s.open == nil {
		s.open = map[uint32]*udpSocket{}
	}
	if uint64(len(s.open)) > uint64(s.Mask) {
		return nil, errors.New("too many UDP sockets")
	}
	for s.open[s.next&s.Mask] != nil {
		s.next++
	}
	s.next++
	return s.add(s.next - 1), nil
}

func (s *Sockets) add(id uint32) *udpSocket {
	u := &udpSocket{Queue: wire.NewQueue(queueSize), s: s, id: id & s.Mask}
	s.open[u.id] = u
	return u
}

// Named is a socket with the number the server has given it.
func (s *Sockets) Named(id uint32) (uni.PacketConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	if s.open == nil {
		s.open = map[uint32]*udpSocket{}
	}
	if s.open[id&s.Mask] != nil {
		return nil, errors.New("the server has given two sockets one number")
	}
	return s.add(id), nil
}

// Got hands a fragment from the server to its socket.
func (s *Sockets) Got(f Fragment) {
	s.mu.Lock()
	u := s.open[f.Socket]
	s.mu.Unlock()
	if u == nil {
		return
	}
	if f.Total > 1 {
		var whole bool
		if f, whole = u.join(f); !whole {
			return
		}
	}
	u.Push(f.Data, f.Peer)
}

// Stop closes all sockets: the connection is over.
func (s *Sockets) Stop(err error) {
	if err == nil {
		err = net.ErrClosed
	}
	s.mu.Lock()
	open := s.open
	s.open, s.err = nil, err
	s.mu.Unlock()
	for _, u := range open {
		u.Queue.Stop(err)
	}
}

type udpSocket struct {
	*wire.Queue
	s  *Sockets
	id uint32

	mu     sync.Mutex
	packet uint16
	size   int // of a datagram, once the library has said that ours was too big

	joinMu sync.Mutex
	parts  []*parts // the oldest first
}

type parts struct {
	packet uint16
	left   int
	pieces [][]byte
	peer   uni.Target
}

func (u *udpSocket) join(f Fragment) (Fragment, bool) {
	if f.Index >= f.Total {
		return f, false
	}
	u.joinMu.Lock()
	defer u.joinMu.Unlock()
	at := -1
	for i, p := range u.parts {
		if p.packet == f.Packet {
			at = i
		}
	}
	if at >= 0 && len(u.parts[at].pieces) != int(f.Total) { // the numbers have gone round
		u.parts = append(u.parts[:at], u.parts[at+1:]...)
		at = -1
	}
	if at < 0 {
		if len(u.parts) == maxUnjoined {
			u.parts = append(u.parts[:0], u.parts[1:]...)
		}
		at = len(u.parts)
		u.parts = append(u.parts, &parts{packet: f.Packet, left: int(f.Total), pieces: make([][]byte, f.Total)})
	}
	p := u.parts[at]
	if p.pieces[f.Index] != nil {
		return f, false
	}
	p.pieces[f.Index] = append(make([]byte, 0, len(f.Data)), f.Data...)
	if f.Index == 0 {
		p.peer = f.Peer
	}
	if p.left--; p.left > 0 {
		return f, false
	}
	u.parts = append(u.parts[:at], u.parts[at+1:]...)
	f.Data, f.Peer = nil, p.peer
	for _, piece := range p.pieces {
		f.Data = append(f.Data, piece...)
	}
	return f, true
}

func (u *udpSocket) WriteTo(p []byte, to uni.Target) (int, error) {
	select {
	case <-u.Done():
		return 0, net.ErrClosed
	default:
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.packet++
	f := Fragment{Socket: u.id, Packet: u.packet, Total: 1, Peer: to, Data: p}
	if u.size == 0 || len(p) <= u.s.Room(f, u.size) {
		err := u.s.Send(f)
		if err == nil {
			return len(p), nil
		}
		var big *quic.DatagramTooLargeError
		if !errors.As(err, &big) {
			return 0, Error(err)
		}
		u.size = int(big.MaxDatagramPayloadSize)
	}
	room := u.s.Room(f, u.size)
	if room <= 0 || (len(p)+room-1)/room > 255 {
		return 0, errors.New("udp: packet is too big")
	}
	f.Total = uint8((len(p) + room - 1) / room)
	for ; f.Index < f.Total; f.Index++ {
		n := min(room, len(p)-int(f.Index)*room)
		f.Data = p[int(f.Index)*room:][:n]
		if err := u.s.Send(f); err != nil {
			return 0, Error(err)
		}
	}
	return len(p), nil
}

func (u *udpSocket) Close() error {
	if u.Queue.Stop(net.ErrClosed) {
		u.s.mu.Lock()
		if u.s.open[u.id] == u {
			delete(u.s.open, u.id)
		}
		u.s.mu.Unlock()
		if u.s.Closed != nil {
			u.s.Closed(u.id)
		}
	}
	return nil
}
