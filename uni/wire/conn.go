package wire

import (
	"bufio"
	"context"
	"errors"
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

func (c *bufferedConn) CloseWrite() error { return CloseWrite(c.Conn) }

// CloseWrite tells the other side that nothing more will be written, while reading goes on. Not every protocol has a way
// to say that: then the error is errors.ErrUnsupported and nothing has happened.
func CloseWrite(c net.Conn) error {
	if w, ok := c.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return errors.ErrUnsupported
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
