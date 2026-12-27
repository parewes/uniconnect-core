// Package trojan is the Trojan client, over TLS or REALITY and any transport.
package trojan

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

const (
	commandTCP = 1
	commandUDP = 3
)

type Config struct {
	Server   uni.Target
	Password string
	Stream   stream.Config
}

type client struct {
	key    string
	stream *stream.Stream
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	if c.Password == "" {
		return nil, errors.New("trojan: empty password")
	}
	s, err := stream.New(c.Stream, via, c.Server)
	if err != nil {
		return nil, fmt.Errorf("trojan: %w", err)
	}
	sum := sha256.Sum224([]byte(c.Password))
	return &client{key: hex.EncodeToString(sum[:]), stream: s}, nil
}

func (t *client) open(ctx context.Context, command byte, to uni.Target) (net.Conn, error) {
	head := append(append([]byte(t.key), '\r', '\n'), command)
	head, err := wire.AppendHostPort(head, wire.Socks, to)
	if err != nil {
		return nil, err
	}
	c, err := t.stream.Dial(ctx)
	if err != nil {
		return nil, err
	}
	return wire.NewHeadConn(c, append(head, '\r', '\n'), nil), nil
}

func (t *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	return t.open(ctx, commandTCP, to)
}

func (t *client) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	c, err := t.open(ctx, commandUDP, first)
	if err != nil {
		return nil, err
	}
	return &packetConn{Conn: c}, nil
}

func (t *client) Close() error {
	t.stream.Close()
	return nil
}

// packetConn: address, length, CR LF, data.
type packetConn struct {
	net.Conn
	mu sync.Mutex
}

func (c *packetConn) WriteTo(p []byte, to uni.Target) (int, error) {
	if len(p) > 0xffff {
		return 0, errors.New("trojan: packet is too big")
	}
	b, err := wire.AppendHostPort(make([]byte, 0, len(p)+280), wire.Socks, to)
	if err != nil {
		return 0, err
	}
	b = append(append(binary.BigEndian.AppendUint16(b, uint16(len(p))), '\r', '\n'), p...)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.Conn.Write(b); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *packetConn) ReadFrom(p []byte) (int, uni.Target, error) {
	from, err := wire.ReadHostPort(c.Conn, wire.Socks)
	if err != nil {
		return 0, from, err
	}
	var h [4]byte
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
