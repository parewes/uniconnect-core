// Package wire holds what several protocols put on the wire the same way: addresses, user ids and a request header
// that travels together with the first data.
package wire

import (
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// Kind is how a protocol numbers the types of addresses.
type Kind struct{ v4, domain, v6 byte }

var (
	V2Ray = Kind{1, 2, 3} // VLESS, VMess, mux.cool
	Socks = Kind{1, 3, 4} // SOCKS5, Shadowsocks, Trojan, AnyTLS
	TUIC  = Kind{1, 0, 2}
	UoT   = Kind{0, 2, 1} // packets of UDP over TCP
)

func appendHost(b []byte, k Kind, t uni.Target) ([]byte, error) {
	switch {
	case t.IsDomain():
		if len(t.Host) > 255 {
			return b, errors.New("domain name is too long")
		}
		return append(append(b, k.domain, byte(len(t.Host))), t.Host...), nil
	case t.IP.Is4():
		return append(append(b, k.v4), t.IP.AsSlice()...), nil
	case t.IP.Is6():
		return append(append(b, k.v6), t.IP.AsSlice()...), nil
	}
	return b, errors.New("empty address")
}

func readHost(r io.Reader, k Kind) (t uni.Target, err error) {
	var b [256]byte
	if _, err = io.ReadFull(r, b[:1]); err != nil {
		return
	}
	size := 0
	switch b[0] {
	case k.v4:
		size = 4
	case k.v6:
		size = 16
	case k.domain:
		if _, err = io.ReadFull(r, b[:1]); err != nil {
			return
		}
		n := int(b[0])
		if _, err = io.ReadFull(r, b[:n]); err != nil {
			return
		}
		return uni.NewTarget(string(b[:n]), 0), nil // some servers send an address as text
	default:
		return t, fmt.Errorf("unknown address type %d", b[0])
	}
	if _, err = io.ReadFull(r, b[:size]); err != nil {
		return
	}
	ip, _ := netip.AddrFromSlice(b[:size])
	t.IP = ip.Unmap()
	return t, nil
}

// AppendPortHost: port, type, address (V2Ray order).
func AppendPortHost(b []byte, k Kind, t uni.Target) ([]byte, error) {
	return appendHost(binary.BigEndian.AppendUint16(b, t.Port), k, t)
}

func ReadPortHost(r io.Reader, k Kind) (uni.Target, error) {
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return uni.Target{}, err
	}
	t, err := readHost(r, k)
	t.Port = binary.BigEndian.Uint16(p[:])
	return t, err
}

// AppendHostPort: type, address, port (SOCKS order).
func AppendHostPort(b []byte, k Kind, t uni.Target) ([]byte, error) {
	b, err := appendHost(b, k, t)
	if err != nil {
		return b, err
	}
	return binary.BigEndian.AppendUint16(b, t.Port), nil
}

func ReadHostPort(r io.Reader, k Kind) (uni.Target, error) {
	t, err := readHost(r, k)
	if err != nil {
		return t, err
	}
	var p [2]byte
	_, err = io.ReadFull(r, p[:])
	t.Port = binary.BigEndian.Uint16(p[:])
	return t, err
}

// UUID parses a user id. Anything that is not a UUID becomes one (version 5, empty namespace), as in Xray.
func UUID(s string) (id [16]byte, err error) {
	if s = strings.TrimSpace(s); s == "" {
		return id, errors.New("empty user id")
	}
	if raw, e := hex.DecodeString(strings.ReplaceAll(s, "-", "")); e == nil && len(raw) == 16 {
		copy(id[:], raw)
		return id, nil
	}
	if len(s) > 30 {
		return id, fmt.Errorf("bad user id %q", s)
	}
	sum := sha1.Sum(append(make([]byte, 16), s...))
	copy(id[:], sum[:16])
	id[6] = id[6]&0x0f | 0x50
	id[8] = id[8]&0x3f | 0x80
	return id, nil
}

// headWait is how long a request header waits for the first data to travel with. Protocols where the server speaks
// first (SSH, SMTP) never write before they read, so the header must leave on its own.
const headWait = 100 * time.Millisecond

// HeadConn sends Head in front of the first data, in one write, and strips the response header with Skip.
type HeadConn struct {
	net.Conn
	mu    sync.Mutex
	head  []byte
	err   error
	timer *time.Timer
	skip  func(io.Reader) error // used by the reader only
}

func NewHeadConn(c net.Conn, head []byte, skip func(io.Reader) error) *HeadConn {
	h := &HeadConn{Conn: c, head: head, skip: skip}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.timer = time.AfterFunc(headWait, func() { _, _ = h.Write(nil) })
	return h
}

func (c *HeadConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.head == nil {
		err := c.err
		c.mu.Unlock()
		if err != nil || len(p) == 0 {
			return 0, err
		}
		return c.Conn.Write(p)
	}
	defer c.mu.Unlock()
	c.timer.Stop()
	n, err := c.Conn.Write(append(c.head, p...))
	c.err, n = err, max(0, n-len(c.head))
	c.head = nil
	return n, err
}

func (c *HeadConn) Read(p []byte) (int, error) {
	if c.skip != nil {
		if err := c.skip(c.Conn); err != nil {
			return 0, err
		}
		c.skip = nil
	}
	return c.Conn.Read(p)
}

func (c *HeadConn) CloseWrite() error {
	if _, err := c.Write(nil); err != nil { // the header, if it is still here
		return err
	}
	return CloseWrite(c.Conn)
}

func (c *HeadConn) Close() error {
	c.timer.Stop()
	return c.Conn.Close()
}
