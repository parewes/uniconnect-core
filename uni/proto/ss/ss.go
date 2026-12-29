// Package ss is the Shadowsocks client: the AEAD ciphers (SIP004) and the 2022 edition (SIP022) with user keys (SIP023).
package ss

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

type Config struct {
	Server   uni.Target
	Method   string
	Password string
	Stream   stream.Config // plain TCP, as a rule
}

type method struct {
	key  int
	aead func(key []byte) (cipher.AEAD, error)
	v22  bool
	aes  bool
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

var methods = map[string]method{
	"aes-128-gcm":                   {key: 16, aead: gcm},
	"aes-192-gcm":                   {key: 24, aead: gcm},
	"aes-256-gcm":                   {key: 32, aead: gcm},
	"chacha20-ietf-poly1305":        {key: 32, aead: chacha20poly1305.New},
	"chacha20-poly1305":             {key: 32, aead: chacha20poly1305.New},
	"xchacha20-ietf-poly1305":       {key: 32, aead: chacha20poly1305.NewX},
	"2022-blake3-aes-128-gcm":       {key: 16, aead: gcm, v22: true, aes: true},
	"2022-blake3-aes-256-gcm":       {key: 32, aead: gcm, v22: true, aes: true},
	"2022-blake3-chacha20-poly1305": {key: 32, aead: chacha20poly1305.New, v22: true},
}

type client struct {
	method
	server uni.Target
	key    []byte   // of the user
	ids    [][]byte // 2022: keys of the servers in front of it
	none   bool
	via    uni.Dialer
	stream *stream.Stream
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	s := &client{server: c.Server, via: via}
	name := strings.ToLower(c.Method)
	if name == "none" || name == "plain" {
		s.none = true
	} else {
		m, ok := methods[name]
		if !ok {
			return nil, fmt.Errorf("shadowsocks: unknown method %q", c.Method)
		}
		if c.Password == "" {
			return nil, errors.New("shadowsocks: empty password")
		}
		s.method = m
		if !m.v22 {
			s.key = PasswordKey(c.Password, m.key)
		} else {
			for _, part := range strings.Split(c.Password, ":") {
				k, err := base64.StdEncoding.DecodeString(part)
				if err != nil || len(k) != m.key {
					return nil, fmt.Errorf("shadowsocks: the key for %s must be %d bytes in base64", name, m.key)
				}
				s.ids = append(s.ids, k)
			}
			last := len(s.ids) - 1
			s.key, s.ids = s.ids[last], s.ids[:last]
			if len(s.ids) > 0 && !m.aes {
				return nil, errors.New("shadowsocks: user keys need an AES method")
			}
		}
	}
	var err error
	if s.stream, err = stream.New(c.Stream, via, c.Server); err != nil {
		return nil, fmt.Errorf("shadowsocks: %w", err)
	}
	return s, nil
}

// PasswordKey is EVP_BytesToKey of OpenSSL with MD5, as the protocol prescribes.
func PasswordKey(password string, size int) []byte {
	var key, prev []byte
	for len(key) < size {
		sum := md5.Sum(append(prev, password...))
		prev = sum[:]
		key = append(key, prev...)
	}
	return key[:size]
}

func derive(what string, size int, parts ...[]byte) []byte {
	var material []byte
	for _, p := range parts {
		material = append(material, p...)
	}
	out := make([]byte, size)
	blake3.DeriveKey(out, what, material)
	return out
}

// session is the cipher of one direction of one connection.
func (s *client) session(salt []byte) (cipher.AEAD, error) {
	if s.v22 {
		return s.aead(derive("shadowsocks 2022 session subkey", s.method.key, s.key, salt))
	}
	k, err := hkdf.Key(sha1.New, s.key, salt, "ss-subkey", s.method.key)
	if err != nil {
		return nil, err
	}
	return s.aead(k)
}

// identity are the encrypted hashes of the keys down the chain, one for every server on the way.
func (s *client) identity(out []byte, block func(key []byte, plain *[16]byte) [16]byte) []byte {
	for i, k := range s.ids {
		next := s.key
		if i+1 < len(s.ids) {
			next = s.ids[i+1]
		}
		hash := blake3.Sum512(next)
		plain := [16]byte(hash[:16])
		sealed := block(k, &plain)
		out = append(out, sealed[:]...)
	}
	return out
}

func encryptBlock(key []byte, b *[16]byte) (out [16]byte) {
	c, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // the length was checked in New
	}
	c.Encrypt(out[:], b[:])
	return
}

func (s *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	addr, err := wire.AppendHostPort(nil, wire.Socks, to)
	if err != nil {
		return nil, err
	}
	c, err := s.stream.Dial(ctx)
	if err != nil {
		return nil, err
	}
	if s.none {
		return wire.NewHeadConn(c, addr, nil), nil
	}
	sc := &streamConn{Conn: c, s: s, addr: addr}
	sc.timer = time.AfterFunc(100*time.Millisecond, func() { _, _ = sc.Write(nil) }) // the server may speak first
	return sc, nil
}

func (s *client) Close() error {
	s.stream.Close()
	return nil
}

// ---------- TCP ----------

// box seals and opens with a counter as the nonce.
type box struct {
	cipher.AEAD
	nonce []byte
}

func newBox(a cipher.AEAD) *box { return &box{AEAD: a, nonce: make([]byte, a.NonceSize())} }

func (b *box) next() {
	for i := range b.nonce {
		if b.nonce[i]++; b.nonce[i] != 0 {
			return
		}
	}
}

func (b *box) seal(dst, plain []byte) []byte {
	dst = b.Seal(dst, b.nonce, plain, nil)
	b.next()
	return dst
}

func (b *box) open(sealed []byte) ([]byte, error) {
	out, err := b.Open(sealed[:0], b.nonce, sealed, nil)
	b.next()
	return out, err
}

type streamConn struct {
	net.Conn
	s     *client
	addr  []byte
	timer *time.Timer

	mu   sync.Mutex
	w    *box
	salt []byte
	werr error

	r       *box
	pending []byte // of in

	// What has come from the server and has not been taken yet: one system call brings several pieces. While little comes, the
	// buffer is small, because most connections wait most of the time.
	in       []byte
	from, to int
	last     int // bytes that the last system call has brought
}

const (
	smallIn = 2 << 10
	bigIn   = 32 << 10
)

// take gives the next n bytes. They are good until the next call.
func (c *streamConn) take(n int) ([]byte, error) {
	for c.to-c.from < n {
		if c.from == c.to {
			c.from, c.to = 0, 0
		}
		if len(c.in) < n || len(c.in) == 0 {
			size := smallIn
			if n > size {
				size = max(n, bigIn)
			}
			b := wire.Buffer(size)
			b = b[:cap(b)]
			c.to = copy(b, c.in[c.from:c.to])
			c.from = 0
			if c.in != nil {
				wire.Release(c.in)
			}
			c.in = b
		} else if len(c.in)-c.from < n {
			c.to = copy(c.in, c.in[c.from:c.to])
			c.from = 0
		}
		m, err := c.Conn.Read(c.in[c.to:])
		if m > 0 {
			c.to += m
			c.last = m
			continue // an error will be there again
		}
		if errors.Is(err, io.EOF) && c.to > c.from {
			return nil, io.ErrUnexpectedEOF
		}
		if err != nil {
			return nil, err
		}
	}
	b := c.in[c.from : c.from+n]
	c.from += n
	return b, nil
}

func (c *streamConn) most() int {
	if c.s.v22 {
		return 0xffff
	}
	return 0x3fff
}

func (c *streamConn) chunks(out, p []byte) []byte {
	for len(p) > 0 {
		n := min(len(p), c.most(), 32<<10)
		at := len(out)
		out = binary.BigEndian.AppendUint16(out, uint16(n))
		out = c.w.seal(out[:at], out[at:])
		out = c.w.seal(out, p[:n])
		p = p[n:]
	}
	return out
}

func (c *streamConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.werr != nil {
		return 0, c.werr
	}
	var out []byte
	if c.w == nil {
		c.timer.Stop()
		var err error
		if out, err = c.first(p); err != nil {
			c.werr = err
			return 0, err
		}
	} else if len(p) == 0 {
		return 0, nil
	} else {
		pieces := (len(p)-1)/min(c.most(), 32<<10) + 1
		b := wire.Buffer(len(p) + pieces*(2+2*c.w.Overhead()))
		defer wire.Release(b)
		out = c.chunks(b[:0], p)
	}
	if _, err := c.Conn.Write(out); err != nil {
		c.werr = err
		return 0, err
	}
	return len(p), nil
}

func (c *streamConn) CloseWrite() error {
	if _, err := c.Write(nil); err != nil {
		return err
	}
	return wire.CloseWrite(c.Conn)
}

// first is the salt, the address and the first data.
func (c *streamConn) first(p []byte) ([]byte, error) {
	c.salt = make([]byte, c.s.method.key)
	_, _ = rand.Read(c.salt)
	a, err := c.s.session(c.salt)
	if err != nil {
		return nil, err
	}
	c.w = newBox(a)
	out := append([]byte(nil), c.salt...)
	if !c.s.v22 {
		return c.chunks(out, append(append([]byte(nil), c.addr...), p...)), nil
	}
	out = c.s.identity(out, func(key []byte, plain *[16]byte) [16]byte {
		return encryptBlock(derive("shadowsocks 2022 identity subkey", c.s.method.key, key, c.salt), plain)
	})
	n := min(len(p), 16<<10)
	padding := 0
	if n == 0 {
		padding = 1 + mrand.IntN(900)
	}
	head := binary.BigEndian.AppendUint16(append([]byte(nil), c.addr...), uint16(padding))
	head = append(append(head, make([]byte, padding)...), p[:n]...)
	fixed := binary.BigEndian.AppendUint64([]byte{0}, uint64(time.Now().Unix()))
	out = c.w.seal(out, binary.BigEndian.AppendUint16(fixed, uint16(len(head))))
	return c.chunks(c.w.seal(out, head), p[n:]), nil
}

func (c *streamConn) piece(size int) ([]byte, error) {
	b, err := c.take(size + c.r.Overhead())
	if err != nil {
		return nil, err
	}
	return c.r.open(b)
}

func fresh(b []byte) error {
	if d := time.Since(time.Unix(int64(binary.BigEndian.Uint64(b)), 0)); d.Abs() > 30*time.Second {
		return fmt.Errorf("shadowsocks: the clocks of the server and this device differ by %s", d.Abs().Round(time.Second))
	}
	return nil
}

func (c *streamConn) begin() error {
	salt, err := c.take(c.s.method.key)
	if err != nil {
		return err
	}
	a, err := c.s.session(salt)
	if err != nil {
		return err
	}
	c.r = newBox(a)
	if !c.s.v22 {
		return nil
	}
	h, err := c.piece(1 + 8 + len(salt) + 2)
	if err != nil {
		return err
	}
	if h[0] != 1 {
		return errors.New("shadowsocks: bad answer of the server")
	}
	if err := fresh(h[1:]); err != nil {
		return err
	}
	c.mu.Lock()
	mine := string(c.salt)
	c.mu.Unlock()
	if string(h[9:9+len(salt)]) != mine {
		return errors.New("shadowsocks: the answer is to another request")
	}
	c.pending, err = c.piece(int(binary.BigEndian.Uint16(h[9+len(salt):])))
	return err
}

func (c *streamConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.r == nil {
		if err := c.begin(); err != nil {
			return 0, err
		}
	}
	for len(c.pending) == 0 {
		if c.from == c.to && len(c.in) > smallIn && c.last < smallIn { // it will wait now
			wire.Release(c.in)
			c.in, c.from, c.to = nil, 0, 0
		}
		h, err := c.piece(2)
		if err != nil {
			return 0, err
		}
		if c.pending, err = c.piece(int(binary.BigEndian.Uint16(h))); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *streamConn) Close() error {
	c.timer.Stop()
	return c.Conn.Close()
}
