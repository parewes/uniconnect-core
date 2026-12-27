// Package mux carries several things over one connection.
package mux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

// XUDP: UDP packets as frames of mux.cool, every packet with its own address, so one connection serves all peers of a
// socket (games and calls need that). VLESS and VMess servers understand it.
type xudp struct {
	net.Conn
	first  uni.Target // what a frame without an address means
	mu     sync.Mutex
	opened bool
}

const (
	statusNew       = 1
	statusKeep      = 2
	statusEnd       = 3
	statusKeepAlive = 4
	optionData      = 1
	optionError     = 2
	networkUDP      = 2
)

// NewXUDP turns a connection opened with the mux command into a packet socket.
func NewXUDP(c net.Conn, first uni.Target) uni.PacketConn { return &xudp{Conn: c, first: first} }

func (c *xudp) WriteTo(p []byte, to uni.Target) (int, error) {
	if len(p) > 0xffff {
		return 0, errors.New("xudp: packet is too big")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	status := byte(statusKeep)
	if !c.opened {
		status = statusNew
	}
	b := make([]byte, 0, len(p)+280)
	b, err := wire.AppendPortHost(append(b, 0, 0, 0, 0, status, optionData, networkUDP), wire.V2Ray, to)
	if err != nil {
		return 0, err
	}
	binary.BigEndian.PutUint16(b, uint16(len(b)-2))
	b = append(binary.BigEndian.AppendUint16(b, uint16(len(p))), p...)
	if _, err = c.Conn.Write(b); err != nil {
		return 0, err
	}
	c.opened = true
	return len(p), nil
}

func (c *xudp) ReadFrom(p []byte) (int, uni.Target, error) {
	for {
		var h [6]byte
		if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
			return 0, uni.Target{}, err
		}
		meta := int(binary.BigEndian.Uint16(h[:])) - 4
		if meta < 0 {
			return 0, uni.Target{}, errors.New("xudp: bad frame")
		}
		from, status, option := c.first, h[4], h[5]
		switch status {
		case statusEnd:
			return 0, uni.Target{}, io.EOF
		case statusKeep, statusKeepAlive:
			rest := &io.LimitedReader{R: c.Conn, N: int64(meta)}
			if status == statusKeep && meta > 0 {
				if _, err := io.ReadFull(rest, h[:1]); err != nil { // network
					return 0, uni.Target{}, err
				}
				var err error
				if from, err = wire.ReadPortHost(rest, wire.V2Ray); err != nil {
					return 0, uni.Target{}, err
				}
			}
			if _, err := io.Copy(io.Discard, rest); err != nil {
				return 0, uni.Target{}, err
			}
		default:
			return 0, uni.Target{}, fmt.Errorf("xudp: unexpected frame %d", status)
		}
		if option&optionError != 0 {
			return 0, uni.Target{}, net.ErrClosed
		}
		if option&optionData == 0 {
			continue
		}
		if _, err := io.ReadFull(c.Conn, h[:2]); err != nil {
			return 0, uni.Target{}, err
		}
		size := int(binary.BigEndian.Uint16(h[:]))
		n := min(size, len(p)) // like a socket: what does not fit is dropped
		if status == statusKeepAlive {
			n = 0
		}
		if _, err := io.ReadFull(c.Conn, p[:n]); err != nil {
			return 0, uni.Target{}, err
		}
		if _, err := io.CopyN(io.Discard, c.Conn, int64(size-n)); err != nil {
			return 0, uni.Target{}, err
		}
		if status == statusKeep {
			return n, from, nil
		}
	}
}

// packets is UDP to one peer: every packet with its length in front.
type packets struct {
	net.Conn
	peer uni.Target
	mu   sync.Mutex
}

// NewPackets is the plain UDP of VLESS: the server knows the only peer from the request.
func NewPackets(c net.Conn, peer uni.Target) uni.PacketConn { return &packets{Conn: c, peer: peer} }

func (c *packets) WriteTo(p []byte, to uni.Target) (int, error) {
	if to != c.peer {
		return 0, fmt.Errorf("udp: this connection reaches only %s", c.peer)
	}
	if len(p) > 0xffff {
		return 0, errors.New("udp: packet is too big")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.Conn.Write(append(binary.BigEndian.AppendUint16(make([]byte, 0, len(p)+2), uint16(len(p))), p...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *packets) ReadFrom(p []byte) (int, uni.Target, error) {
	var h [2]byte
	if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
		return 0, uni.Target{}, err
	}
	size := int(binary.BigEndian.Uint16(h[:]))
	n := min(size, len(p))
	if _, err := io.ReadFull(c.Conn, p[:n]); err != nil {
		return 0, uni.Target{}, err
	}
	_, err := io.CopyN(io.Discard, c.Conn, int64(size-n))
	return n, c.peer, err
}
