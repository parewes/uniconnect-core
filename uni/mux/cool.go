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

// Cool is one TCP stream inside of mux.cool: v2ray-plugin always puts one there.
type Cool struct {
	net.Conn
	mu   sync.Mutex
	head []byte
	left int
}

func NewCool(c net.Conn, to uni.Target) (net.Conn, error) {
	b, err := wire.AppendPortHost([]byte{0, 0, 0, 0, 1, 0, 1}, wire.V2Ray, to) // size, id 0, new, no data yet, TCP
	if err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint16(b, uint16(len(b)-2))
	return &Cool{Conn: c, head: b}, nil
}

const coolMost = 8 << 10 // of one frame: servers read them into buffers of this size

func (c *Cool) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.head
	for b := p; len(b) > 0; {
		n := min(len(b), coolMost)
		out = binary.BigEndian.AppendUint16(append(out, 0, 4, 0, 0, 2, 1), uint16(n)) // keep, with data
		out = append(out, b[:n]...)
		b = b[n:]
	}
	c.head = nil
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *Cool) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for c.left == 0 {
		var h [2]byte
		if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(h[:]))
		if n < 4 || n > 512 {
			return 0, errors.New("mux: bad frame")
		}
		meta := make([]byte, n)
		if _, err := io.ReadFull(c.Conn, meta); err != nil {
			return 0, err
		}
		size := 0
		if meta[3]&1 != 0 {
			if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
				return 0, err
			}
			size = int(binary.BigEndian.Uint16(h[:]))
		}
		switch meta[2] {
		case 3: // the end
			return 0, io.EOF
		case 4: // keep alive
			if _, err := io.CopyN(io.Discard, c.Conn, int64(size)); err != nil {
				return 0, err
			}
			continue
		}
		c.left = size
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}
