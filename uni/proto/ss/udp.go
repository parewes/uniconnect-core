package ss

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

// ListenUDP: packets go to the server over UDP, past the transport of the stream.
func (s *client) ListenUDP(ctx context.Context, _ uni.Target) (uni.PacketConn, error) {
	pc, err := s.via.ListenUDP(ctx, s.server)
	if err != nil {
		return nil, err
	}
	c := &packetConn{PacketConn: pc, s: s}
	if s.v22 {
		_, _ = rand.Read(c.session[:])
		if s.aes {
			c.mine, err = s.session(c.session[:])
		} else {
			c.mine, err = chacha20poly1305.NewX(s.key)
		}
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
	}
	return c, nil
}

type packetConn struct {
	uni.PacketConn
	s *client

	// 2022
	session [8]byte
	mine    cipher.AEAD
	mu      sync.Mutex
	number  uint64

	// 2022, reader only: the server has sessions of its own, a restarted one begins a new
	theirs   [8]byte
	theirBox cipher.AEAD
	seen     window
}

func (c *packetConn) WriteTo(p []byte, to uni.Target) (int, error) {
	addr, err := wire.AppendHostPort(nil, wire.Socks, to)
	if err != nil {
		return 0, err
	}
	var out []byte
	switch {
	case c.s.none:
		out = append(addr, p...)
	case c.s.v22:
		out = c.seal22(addr, p)
	default:
		out = make([]byte, c.s.method.key, len(p)+len(addr)+64)
		_, _ = rand.Read(out)
		a, err := c.s.session(out)
		if err != nil {
			return 0, err
		}
		out = a.Seal(out, make([]byte, a.NonceSize()), append(addr, p...), nil)
	}
	if _, err := c.PacketConn.WriteTo(out, c.s.server); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *packetConn) seal22(addr, p []byte) []byte {
	c.mu.Lock()
	number := c.number
	c.number++
	c.mu.Unlock()
	head := [16]byte{}
	copy(head[:], c.session[:])
	binary.BigEndian.PutUint64(head[8:], number)

	body := binary.BigEndian.AppendUint64([]byte{0}, uint64(time.Now().Unix()))
	body = append(append(append(body, 0, 0), addr...), p...) // no padding

	if !c.s.aes {
		nonce := make([]byte, chacha20poly1305.NonceSizeX, len(body)+64)
		_, _ = rand.Read(nonce)
		return c.mine.Seal(nonce, nonce, append(head[:], body...), nil)
	}
	outer := c.s.key // the first server on the way opens the header
	if len(c.s.ids) > 0 {
		outer = c.s.ids[0]
	}
	sealed := encryptBlock(outer, &head)
	out := c.s.identity(append([]byte(nil), sealed[:]...), func(key []byte, plain *[16]byte) [16]byte {
		for i := range plain {
			plain[i] ^= head[i]
		}
		return encryptBlock(key, plain)
	})
	return c.mine.Seal(out, head[4:16], body, nil)
}

var errPacket = errors.New("shadowsocks: bad packet")

func (c *packetConn) ReadFrom(p []byte) (int, uni.Target, error) {
	b := make([]byte, len(p)+400)
	for {
		n, _, err := c.PacketConn.ReadFrom(b)
		if err != nil {
			return 0, uni.Target{}, err
		}
		plain, err := c.open(b[:n])
		if err != nil {
			continue // somebody else's, damaged or repeated
		}
		r := bytes.NewReader(plain)
		from, err := wire.ReadHostPort(r, wire.Socks)
		if err != nil {
			continue
		}
		return copy(p, plain[len(plain)-r.Len():]), from, nil
	}
}

func (c *packetConn) open(b []byte) ([]byte, error) {
	if c.s.none {
		return b, nil
	}
	if c.s.v22 {
		return c.open22(b)
	}
	size := c.s.method.key
	if len(b) < size {
		return nil, errPacket
	}
	a, err := c.s.session(b[:size])
	if err != nil {
		return nil, err
	}
	return a.Open(b[size:size], make([]byte, a.NonceSize()), b[size:], nil)
}

func (c *packetConn) open22(b []byte) ([]byte, error) {
	var head [16]byte
	var body []byte
	box := c.theirBox
	if c.s.aes {
		if len(b) < 32 {
			return nil, errPacket
		}
		k, err := aes.NewCipher(c.s.key)
		if err != nil {
			return nil, err
		}
		k.Decrypt(head[:], b[:16])
		if box == nil || [8]byte(head[:8]) != c.theirs {
			if box, err = c.s.session(head[:8]); err != nil {
				return nil, err
			}
		}
		if body, err = box.Open(b[16:16], head[4:16], b[16:], nil); err != nil {
			return nil, err
		}
	} else {
		const size = chacha20poly1305.NonceSizeX
		if len(b) < size {
			return nil, errPacket
		}
		plain, err := c.mine.Open(b[size:size], b[:size], b[size:], nil)
		if err != nil {
			return nil, err
		}
		if len(plain) < 16 {
			return nil, errPacket
		}
		head, body = [16]byte(plain[:16]), plain[16:]
	}
	// type, time, session of the client, length of the padding
	if len(body) < 19 || body[0] != 1 || [8]byte(body[9:17]) != c.session {
		return nil, errPacket
	}
	if err := fresh(body[1:]); err != nil {
		return nil, err
	}
	skip := 19 + int(binary.BigEndian.Uint16(body[17:]))
	if len(body) < skip {
		return nil, errPacket
	}
	if [8]byte(head[:8]) != c.theirs || c.theirBox == nil && c.s.aes {
		c.theirs, c.theirBox, c.seen = [8]byte(head[:8]), box, window{}
	}
	if !c.seen.accept(binary.BigEndian.Uint64(head[8:])) {
		return nil, errPacket
	}
	return body[skip:], nil
}

// window drops packets that have been seen already. The last 64 may come in any order.
type window struct {
	any  bool
	top  uint64
	bits uint64
}

func (w *window) accept(n uint64) bool {
	switch {
	case !w.any:
		w.any, w.top, w.bits = true, n, 1
		return true
	case n > w.top:
		if d := n - w.top; d < 64 {
			w.bits = w.bits<<d | 1
		} else {
			w.bits = 1
		}
		w.top = n
		return true
	}
	d := w.top - n
	if d >= 64 || w.bits>>d&1 != 0 {
		return false
	}
	w.bits |= 1 << d
	return true
}
