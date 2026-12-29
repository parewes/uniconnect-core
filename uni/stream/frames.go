package stream

import (
	"encoding/binary"
	"io"
	"net"

	"golang.org/x/net/http2"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// newH2Conn begins HTTP/2 over c.
func newH2Conn(t *http2.Transport, c net.Conn) (*http2.ClientConn, error) {
	if uni.HTTPFrame > 0 {
		c = &smallFrames{Conn: c, most: uni.HTTPFrame}
	}
	return t.NewClientConn(c)
}

// smallFrames makes the settings of the server say that it takes only small frames. The HTTP library of Go keeps a buffer of
// the longest possible frame, up to 512 KiB, for every request that sends its body bit by bit: for XHTTP and gRPC that is
// every open connection. There is no setting for it. Frames shorter than the server allows are always right.
type smallFrames struct {
	net.Conn
	most uint32
	seen bool
	head []byte // what has been read and is still to be given away
	err  error  // what comes after it
}

func (c *smallFrames) Read(p []byte) (int, error) {
	if !c.seen {
		c.seen = true
		c.settings()
	}
	if len(c.head) > 0 {
		n := copy(p, c.head)
		if c.head = c.head[n:]; len(c.head) == 0 {
			c.head = nil
		}
		return n, nil
	}
	if c.err != nil {
		return 0, c.err
	}
	return c.Conn.Read(p)
}

// settings reads the first frame of the server: it is always this one (RFC 9113, 3.4). Anything else is left as it is, the
// library will say what is wrong with it.
func (c *smallFrames) settings() {
	const (
		frameHead    = 9
		kindSettings = 4
		maxFrameSize = 5
	)
	read := func(n int) bool {
		at := len(c.head)
		c.head = append(c.head, make([]byte, n)...)
		n, c.err = io.ReadFull(c.Conn, c.head[at:])
		c.head = c.head[:at+n]
		return c.err == nil
	}
	if !read(frameHead) {
		return
	}
	size := int(c.head[0])<<16 | int(c.head[1])<<8 | int(c.head[2])
	if c.head[3] != kindSettings || size%6 != 0 || size > 4096 || !read(size) {
		return
	}
	for at := frameHead; at < len(c.head); at += 6 {
		if value := c.head[at+2:]; binary.BigEndian.Uint16(c.head[at:]) == maxFrameSize && binary.BigEndian.Uint32(value) > c.most {
			binary.BigEndian.PutUint32(value, c.most)
		}
	}
}
