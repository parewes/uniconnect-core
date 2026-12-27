// Package vmess is the VMess client with the AEAD header (alterId 0), the only one servers accept today.
// The format follows sing-vmess (GPL-3.0) and Xray-core (MPL-2.0).
package vmess

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/mux"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

const (
	commandTCP = 1
	commandUDP = 2
	commandMux = 3

	securityAES    = 3
	securityChaCha = 4
	securityNone   = 5

	optionChunks  = 1
	optionMasking = 4
	optionPadding = 8

	overhead = 16
	maxChunk = 15000
)

type Config struct {
	Server   uni.Target
	ID       string
	Security string // auto | aes-128-gcm | chacha20-poly1305 | none | zero
	PlainUDP bool   // one peer per connection instead of XUDP
	Stream   stream.Config
}

type client struct {
	key      [16]byte
	security byte
	plain    bool
	stream   *stream.Stream
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	id, err := wire.UUID(c.ID)
	if err != nil {
		return nil, fmt.Errorf("vmess: %w", err)
	}
	v := &client{plain: c.PlainUDP, key: md5.Sum(append(id[:], "c48619fe-8f02-49e0-b9e9-edf763e17e21"...))}
	switch strings.ToLower(c.Security) {
	case "", "auto":
		v.security = securityChaCha
		switch runtime.GOARCH { // AES in hardware
		case "amd64", "arm64", "s390x":
			v.security = securityAES
		}
	case "aes-128-gcm":
		v.security = securityAES
	case "chacha20-poly1305":
		v.security = securityChaCha
	case "none", "zero":
		v.security = securityNone
	default:
		return nil, fmt.Errorf("vmess: unsupported security %q", c.Security)
	}
	if v.stream, err = stream.New(c.Stream, via, c.Server); err != nil {
		return nil, fmt.Errorf("vmess: %w", err)
	}
	return v, nil
}

// kdf is HMAC-SHA256 nested as many times as there are parts of the path.
func kdf(key []byte, path ...[]byte) []byte {
	make := func() hash.Hash { return hmac.New(sha256.New, []byte("VMess AEAD KDF")) }
	for _, p := range path {
		inner := make
		make = func() hash.Hash { return hmac.New(inner, p) }
	}
	h := make()
	h.Write(key)
	return h.Sum(nil)
}

func gcm(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // the length is fixed
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return a
}

// request is what both sides derive the keys of one connection from.
type request struct {
	key, nonce [16]byte
	check      byte
	option     byte
}

func (v *client) header(command byte, to uni.Target) (*request, []byte, error) {
	r := &request{}
	var random [16 + 16 + 1 + 1 + 4 + 8]byte
	_, _ = rand.Read(random[:])
	copy(r.key[:], random[:16])
	copy(r.nonce[:], random[16:32])
	r.check = random[32]
	padding := int(random[33] & 15)
	switch {
	case v.security != securityNone:
		r.option = optionChunks | optionMasking | optionPadding
	case command == commandUDP:
		r.option = optionChunks
	}

	h := append([]byte{1}, r.nonce[:]...)
	h = append(append(h, r.key[:]...), r.check, r.option, byte(padding<<4)|v.security, 0, command)
	if command != commandMux {
		var err error
		if h, err = wire.AppendPortHost(h, wire.V2Ray, to); err != nil {
			return nil, nil, err
		}
	}
	h = append(h, make([]byte, padding)...)
	sum := fnv.New32a()
	_, _ = sum.Write(h)
	h = sum.Sum(h)

	id := binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()))
	id = append(id, random[34:38]...)
	id = binary.BigEndian.AppendUint32(id, crc32.ChecksumIEEE(id))
	block, err := aes.NewCipher(kdf(v.key[:], []byte("AES Auth ID Encryption"))[:16])
	if err != nil {
		return nil, nil, err
	}
	block.Encrypt(id, id)

	nonce := random[38:46]
	seal := func(out []byte, what string, plain []byte) []byte {
		k := kdf(v.key[:], []byte("VMess Header AEAD Key"+what), id, nonce)[:16]
		n := kdf(v.key[:], []byte("VMess Header AEAD Nonce"+what), id, nonce)[:12]
		return gcm(k).Seal(out, n, plain, id)
	}
	out := seal(append([]byte(nil), id...), "_Length", binary.BigEndian.AppendUint16(nil, uint16(len(h))))
	return r, seal(append(out, nonce...), "", h), nil
}

func half(b [16]byte) []byte {
	sum := sha256.Sum256(b[:])
	return sum[:16]
}

// response reads the header of the answer.
func (r *request) response(from io.Reader) error {
	key, nonce := half(r.key), half(r.nonce)
	open := func(what string, size int) ([]byte, error) {
		b := make([]byte, size+overhead)
		if _, err := io.ReadFull(from, b); err != nil {
			return nil, err
		}
		return gcm(kdf(key, []byte("AEAD Resp Header "+what+"Key"))[:16]).Open(b[:0], kdf(nonce, []byte("AEAD Resp Header "+what+"IV"))[:12], b, nil)
	}
	b, err := open("Len ", 2)
	if err != nil {
		return err
	}
	if b, err = open("", int(binary.BigEndian.Uint16(b))); err != nil {
		return err
	}
	if len(b) < 4 || b[0] != r.check {
		return errors.New("vmess: bad answer of the server")
	}
	return nil // commands of the server (dynamic ports) are not used any more
}

func (v *client) open(ctx context.Context, command byte, to uni.Target) (net.Conn, error) {
	r, head, err := v.header(command, to)
	if err != nil {
		return nil, err
	}
	c, err := v.stream.Dial(ctx)
	if err != nil {
		return nil, err
	}
	hc := wire.NewHeadConn(c, head, r.response)
	if r.option == 0 {
		return hc, nil
	}
	return &conn{Conn: hc,
		w: newChunks(v.security, r.option, r.key[:], r.nonce[:]),
		r: newChunks(v.security, r.option, half(r.key), half(r.nonce))}, nil
}

func (v *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	return v.open(ctx, commandTCP, to)
}

func (v *client) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	if !v.plain {
		c, err := v.open(ctx, commandMux, first)
		if err != nil {
			return nil, err
		}
		return mux.NewXUDP(c, first), nil
	}
	c, err := v.open(ctx, commandUDP, first)
	if err != nil {
		return nil, err
	}
	return &packetConn{conn: c.(*conn), peer: first}, nil
}

func (v *client) Close() error {
	v.stream.Close()
	return nil
}

// ---------- body ----------

// chunks is one direction of the body: lengths hidden with SHAKE128, random padding, AEAD with a counter.
type chunks struct {
	aead    cipher.AEAD // nil: no encryption
	nonce   [12]byte
	count   uint16
	shake   *sha3.SHAKE
	padding bool
}

func newChunks(security, option byte, key, nonce []byte) *chunks {
	c := &chunks{padding: option&optionPadding != 0}
	copy(c.nonce[:], nonce)
	switch security {
	case securityAES:
		c.aead = gcm(key)
	case securityChaCha:
		a := md5.Sum(key)
		b := md5.Sum(a[:])
		c.aead, _ = chacha20poly1305.New(append(a[:], b[:]...)) // 32 bytes: no error
	}
	if option&optionMasking != 0 {
		c.shake = sha3.NewSHAKE128()
		_, _ = c.shake.Write(nonce)
	}
	return c
}

// next is the padding and the mask of the length of the next chunk, in this order.
func (c *chunks) next() (padding int, mask uint16) {
	if c.shake == nil {
		return
	}
	var b [2]byte
	if c.padding {
		_, _ = c.shake.Read(b[:])
		padding = int(binary.BigEndian.Uint16(b[:]) % 64)
	}
	_, _ = c.shake.Read(b[:])
	return padding, binary.BigEndian.Uint16(b[:])
}

func (c *chunks) turn() []byte {
	binary.BigEndian.PutUint16(c.nonce[:], c.count)
	c.count++
	return c.nonce[:]
}

func (c *chunks) append(out, p []byte) []byte {
	padding, mask := c.next()
	size := len(p) + padding
	if c.aead != nil {
		size += overhead
	}
	out = binary.BigEndian.AppendUint16(out, uint16(size)^mask)
	if c.aead != nil {
		out = c.aead.Seal(out, c.turn(), p, nil)
	} else {
		out = append(out, p...)
	}
	if padding > 0 {
		at := len(out)
		out = append(out, make([]byte, padding)...)
		_, _ = rand.Read(out[at:])
	}
	return out
}

func (c *chunks) read(from io.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(from, h[:]); err != nil {
		return nil, err
	}
	padding, mask := c.next()
	b := make([]byte, binary.BigEndian.Uint16(h[:])^mask)
	if _, err := io.ReadFull(from, b); err != nil {
		return nil, err
	}
	if len(b) < padding {
		return nil, errors.New("vmess: bad length of a chunk")
	}
	b = b[:len(b)-padding]
	if c.aead != nil && len(b) > 0 {
		var err error
		if b, err = c.aead.Open(b[:0], c.turn(), b, nil); err != nil {
			return nil, err
		}
	}
	if len(b) == 0 { // an empty chunk is the end
		return nil, io.EOF
	}
	return b, nil
}

type conn struct {
	net.Conn
	mu      sync.Mutex
	w, r    *chunks
	pending []byte
}

func (c *conn) Write(p []byte) (int, error) {
	if len(p) == 0 { // would mean the end
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]byte, 0, len(p)+(len(p)/maxChunk+1)*100)
	for rest := p; len(rest) > 0; {
		n := min(len(rest), maxChunk)
		out = c.w.append(out, rest[:n])
		rest = rest[n:]
	}
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.pending) == 0 {
		var err error
		if c.pending, err = c.r.read(c.Conn); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

// packetConn: a chunk is a packet.
type packetConn struct {
	*conn
	peer uni.Target
}

func (c *packetConn) WriteTo(p []byte, to uni.Target) (int, error) {
	if to != c.peer {
		return 0, fmt.Errorf("udp: this connection reaches only %s", c.peer)
	}
	if len(p) > maxChunk {
		return 0, errors.New("vmess: packet is too big")
	}
	return c.conn.Write(p)
}

func (c *packetConn) ReadFrom(p []byte) (int, uni.Target, error) {
	b, err := c.r.read(c.Conn)
	return copy(p, b), c.peer, err
}
