package stream

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"sync"

	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

// ShadowTLS by ihciah (https://github.com/ihciah/shadow-tls): the server passes a real TLS handshake with a known site on, and
// afterwards the connection carries something else in records that look like TLS. The TLS itself protects nothing here, what
// is inside has to be encrypted.

func (s *Stream) checkShadowTLS() error {
	t := s.cfg.TLS
	if t == nil {
		return errors.New("shadowtls: no site to borrow (sni)")
	}
	switch s.cfg.Version {
	case 1:
		t.TLS12, t.Fingerprint = true, "" // no browser stops at TLS 1.2
	case 2:
		// what the site says after the handshake cannot be told from data: a site with HTTP/2 would speak at once
		t.SmallKeys, t.HTTP1 = true, true
	case 3:
		if t.Fingerprint == "" { // the hello has to be signed
			t.Fingerprint = "chrome"
		}
	default:
		return fmt.Errorf("shadowtls: unknown version %d", s.cfg.Version)
	}
	if s.cfg.Password == "" && s.cfg.Version > 1 {
		return errors.New("shadowtls: empty password")
	}
	if len(t.ALPN) == 0 {
		t.ALPN = []string{"h2", "http/1.1"}
	}
	return nil
}

func (s *Stream) shadowTLS(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	c, err := s.via.DialTCP(ctx, s.server)
	if err != nil {
		return nil, err
	}
	key := []byte(s.cfg.Password)
	switch s.cfg.Version {
	case 1:
		_, err = s.cfg.TLS.Client(ctx, c)
		return c, err
	case 2:
		h := &hashed{Conn: c, sum: hmac.New(sha1.New, key)}
		if _, err = s.cfg.TLS.Client(ctx, h); err != nil {
			return nil, err
		}
		return &shadow2{Conn: c, proof: h.sum.Sum(nil)[:8]}, nil
	}
	t := *s.cfg.TLS
	t.SignHello = func(hello []byte) {
		id := hello[tlsx.SessionIDAt : tlsx.SessionIDAt+32]
		_, _ = rand.Read(id[:28])
		clear(id[28:])
		copy(id[28:], sign(key, hello)[:4])
	}
	h := &shadowHello{Conn: c, key: key}
	if _, err = t.Client(ctx, h); err != nil {
		return nil, err
	}
	if !h.proven {
		_ = c.Close()
		return nil, errors.New("shadowtls: the server is not ShadowTLS 3, or the password is wrong")
	}
	x := &shadow3{Conn: c, up: hmac.New(sha1.New, key), down: hmac.New(sha1.New, key), before: h.sum}
	_, _ = x.up.Write(append(h.random, 'C'))
	_, _ = x.down.Write(append(h.random[:32:32], 'S'))
	return x, nil
}

func sign(key []byte, data ...[]byte) []byte {
	h := hmac.New(sha1.New, key)
	for _, d := range data {
		_, _ = h.Write(d)
	}
	return h.Sum(nil)
}

func readRecord(r io.Reader) ([]byte, error) {
	h := make([]byte, 5)
	if _, err := io.ReadFull(r, h); err != nil {
		return nil, err
	}
	b := append(h, make([]byte, binary.BigEndian.Uint16(h[3:]))...)
	_, err := io.ReadFull(r, b[5:])
	return b, err
}

// ---------- version 2: the first data proves that the client has seen the handshake ----------

type hashed struct {
	net.Conn
	sum hash.Hash
}

func (h *hashed) Read(p []byte) (int, error) {
	n, err := h.Conn.Read(p)
	_, _ = h.sum.Write(p[:n])
	return n, err
}

type shadow2 struct {
	net.Conn
	mu    sync.Mutex
	proof []byte
	left  int
}

func (c *shadow2) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := append(c.proof, p...)
	var out []byte
	for len(b) > 0 {
		n := min(len(b), maxTLS)
		out = append(record(out, 23, n), b[:n]...)
		b = b[n:]
	}
	c.proof = nil
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *shadow2) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for c.left == 0 {
		var h [5]byte
		if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
			return 0, err
		}
		if h[0] != 23 {
			return 0, fmt.Errorf("shadowtls: unexpected record %d", h[0])
		}
		c.left = int(binary.BigEndian.Uint16(h[3:]))
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

func (c *shadow2) CloseWrite() error { return wire.CloseWrite(c.Conn) }

// ---------- version 3: every record is signed ----------

// shadowHello is under the TLS client during the handshake. The server signs and masks the encrypted records of the site.
type shadowHello struct {
	net.Conn
	key    []byte
	random []byte // of the ServerHello
	sum    hash.Hash
	mask   [32]byte
	proven bool
	left   []byte
}

func (c *shadowHello) Read(p []byte) (int, error) {
	if len(c.left) == 0 {
		b, err := readRecord(c.Conn)
		if err != nil {
			return 0, err
		}
		const at = 5 + 1 + 3 + 2
		switch {
		case b[0] == 22 && b[5] == 2 && len(b) >= at+32 && c.sum == nil: // a retry has the same random for both sides
			c.random = append([]byte(nil), b[at:at+32]...)
			c.sum = hmac.New(sha1.New, c.key)
			_, _ = c.sum.Write(c.random)
			c.mask = sha256.Sum256(append(append([]byte(nil), c.key...), c.random...))
		case b[0] == 23:
			if len(b) <= 9 || c.sum == nil {
				return 0, errors.New("shadowtls: the server is not ShadowTLS 3, or the password is wrong")
			}
			_, _ = c.sum.Write(b[9:])
			if !hmac.Equal(c.sum.Sum(nil)[:4], b[5:9]) {
				return 0, errors.New("shadowtls: the server is not ShadowTLS 3, or the password is wrong")
			}
			c.proven = true
			for i := range b[9:] {
				b[9+i] ^= c.mask[i%32]
			}
			b = append(record(nil, 23, len(b)-9), b[9:]...)
		}
		c.left = b
	}
	n := copy(p, c.left)
	c.left = c.left[n:]
	return n, nil
}

type shadow3 struct {
	net.Conn
	mu     sync.Mutex
	up     hash.Hash
	down   hash.Hash
	before hash.Hash // records of the site may still be on their way (session tickets)
	left   []byte
}

func (c *shadow3) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []byte
	for b := p; len(b) > 0; {
		n := min(len(b), maxTLS)
		_, _ = c.up.Write(b[:n])
		sum := c.up.Sum(nil)[:4]
		_, _ = c.up.Write(sum)
		out = append(append(record(out, 23, n+4), sum...), b[:n]...)
		b = b[n:]
	}
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *shadow3) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(c.left) == 0 {
		b, err := readRecord(c.Conn)
		if err != nil {
			return 0, err
		}
		if b[0] == 21 {
			return 0, io.EOF
		}
		if b[0] != 23 || len(b) < 9 {
			return 0, fmt.Errorf("shadowtls: unexpected record %d", b[0])
		}
		if c.before != nil {
			_, _ = c.before.Write(b[9:])
			if hmac.Equal(c.before.Sum(nil)[:4], b[5:9]) {
				continue
			}
			c.before = nil
		}
		_, _ = c.down.Write(b[9:])
		sum := c.down.Sum(nil)[:4]
		_, _ = c.down.Write(sum)
		if !hmac.Equal(sum, b[5:9]) {
			return 0, errors.New("shadowtls: somebody has changed the data")
		}
		c.left = b[9:]
	}
	n := copy(p, c.left)
	c.left = c.left[n:]
	return n, nil
}

func (c *shadow3) CloseWrite() error { return wire.CloseWrite(c.Conn) }
