package wire

import (
	"bufio"
	"context"
	"net"
	"time"
)

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

// Buffered returns first what r has read from c beyond the handshake, then reads c itself.
func Buffered(c net.Conn, r *bufio.Reader) net.Conn {
	if r.Buffered() == 0 {
		return c
	}
	return &bufferedConn{Conn: c, r: r}
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.r != nil {
		if c.r.Buffered() > 0 {
			return c.r.Read(p)
		}
		c.r = nil
	}
	return c.Conn.Read(p)
}

// Handshake runs f, which talks over c, and interrupts it when ctx ends. On an error c is closed.
func Handshake(ctx context.Context, c net.Conn, f func() error) error {
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	err := f()
	if !stop() {
		err = context.Cause(ctx)
	}
	if err != nil {
		_ = c.Close()
	}
	return err
}
