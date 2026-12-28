package mux

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

// UDP over TCP by SagerNet, version 2: the client asks the server for a connection to a magic name, and the server
// takes what comes for packets. AnyTLS, Shadowsocks and NaiveProxy servers of sing-box understand it.

// UoTTarget is the magic name.
var UoTTarget = uni.Target{Host: "sp.v2.udp-over-tcp.arpa"}

type uot struct {
	net.Conn
	kind wire.Kind
	mu   sync.Mutex
}

// NewAddressed is for connections that carry packets as address, length, data.
func NewAddressed(c net.Conn, k wire.Kind) uni.PacketConn { return &uot{Conn: c, kind: k} }

// NewUoT turns a connection to UoTTarget into a packet socket.
func NewUoT(c net.Conn, first uni.Target) (uni.PacketConn, error) {
	// 0: the peers are in the packets. The address of the first one is only for the log of the server.
	head, err := wire.AppendHostPort([]byte{0}, wire.Socks, first)
	if err != nil {
		return nil, err
	}
	return NewAddressed(wire.NewHeadConn(c, head, nil), wire.UoT), nil
}

func (c *uot) WriteTo(p []byte, to uni.Target) (int, error) {
	if len(p) > 0xffff {
		return 0, errors.New("udp: packet is too big")
	}
	b, err := wire.AppendHostPort(make([]byte, 0, len(p)+280), c.kind, to)
	if err != nil {
		return 0, err
	}
	b = append(binary.BigEndian.AppendUint16(b, uint16(len(p))), p...)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.Conn.Write(b); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *uot) ReadFrom(p []byte) (int, uni.Target, error) {
	from, err := wire.ReadHostPort(c.Conn, c.kind)
	if err != nil {
		return 0, from, err
	}
	var h [2]byte
	if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
		return 0, from, err
	}
	size := int(binary.BigEndian.Uint16(h[:]))
	n := min(size, len(p))
	if _, err := io.ReadFull(c.Conn, p[:n]); err != nil {
		return 0, from, err
	}
	_, err = io.CopyN(io.Discard, c.Conn, int64(size-n))
	return n, from, err
}
