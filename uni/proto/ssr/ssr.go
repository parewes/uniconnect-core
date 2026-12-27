// Package ssr is the client of ShadowsocksR: old stream ciphers, a protocol that signs what goes through them and a
// disguise. It is here for subscriptions that still have such servers: the protocol is weak, new servers should use
// something else. After the source of ShadowsocksR by breakwa11 and its Go port in mihomo.
package ssr

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/proto/ss"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

type Config struct {
	Server        uni.Target
	Method        string
	Password      string
	Protocol      string // origin by default
	ProtocolParam string // "user id:password" on servers with several users
	Obfs          string // plain by default
	ObfsParam     string // the host to show
}

// method is a stream cipher. iv 0: nothing is encrypted here (none).
type method struct {
	key, iv int
	open    func(key, iv []byte, decrypt bool) (cipher.Stream, error)
}

func block(f func(b cipher.Block, iv []byte, decrypt bool) cipher.Stream) func(key, iv []byte, decrypt bool) (cipher.Stream, error) {
	return func(key, iv []byte, decrypt bool) (cipher.Stream, error) {
		b, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return f(b, iv, decrypt), nil
	}
}

func chacha(key, iv []byte, _ bool) (cipher.Stream, error) {
	return chacha20.NewUnauthenticatedCipher(key, iv)
}

var (
	ctr = block(func(b cipher.Block, iv []byte, _ bool) cipher.Stream { return cipher.NewCTR(b, iv) })
	cfb = block(func(b cipher.Block, iv []byte, decrypt bool) cipher.Stream {
		if decrypt {
			return cipher.NewCFBDecrypter(b, iv) //nolint:staticcheck // the protocol is what it is
		}
		return cipher.NewCFBEncrypter(b, iv) //nolint:staticcheck
	})
)

var methods = map[string]method{
	"none":          {key: 16},
	"dummy":         {key: 16},
	"aes-128-ctr":   {16, 16, ctr},
	"aes-192-ctr":   {24, 16, ctr},
	"aes-256-ctr":   {32, 16, ctr},
	"aes-128-cfb":   {16, 16, cfb},
	"aes-192-cfb":   {24, 16, cfb},
	"aes-256-cfb":   {32, 16, cfb},
	"chacha20-ietf": {32, chacha20.NonceSize, chacha},
	"xchacha20":     {32, chacha20.NonceSizeX, chacha},
	"rc4-md5": {16, 16, func(key, iv []byte, _ bool) (cipher.Stream, error) {
		sum := md5.Sum(append(bytes.Clone(key), iv...))
		return rc4.NewCipher(sum[:])
	}},
}

type client struct {
	c   Config
	m   method
	key []byte
	via uni.Dialer
	// protocol makes the state of one connection; for packets the one with an empty iv is enough.
	protocol func(iv []byte) protocol
	disguise func(net.Conn) net.Conn
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	m, ok := methods[strings.ToLower(c.Method)]
	if !ok {
		return nil, fmt.Errorf("ssr: unknown method %q", c.Method)
	}
	s := &client{c: c, m: m, key: ss.PasswordKey(c.Password, m.key), via: via}
	overhead, err := s.pickObfs()
	if err != nil {
		return nil, err
	}
	return s, s.pickProtocol(overhead)
}

func (s *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	addr, err := wire.AppendHostPort(nil, wire.Socks, to)
	if err != nil {
		return nil, err
	}
	c, err := s.via.DialTCP(ctx, s.c.Server)
	if err != nil {
		return nil, err
	}
	x := &streamConn{Conn: s.disguise(c), s: s}
	if s.m.iv > 0 {
		x.iv = make([]byte, s.m.iv)
		_, _ = rand.Read(x.iv)
		if x.enc, err = s.m.open(s.key, x.iv, false); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	x.p = s.protocol(x.iv)
	x.first = x.iv
	return wire.NewHeadConn(x, addr, nil), nil
}

func (s *client) ListenUDP(ctx context.Context, _ uni.Target) (uni.PacketConn, error) {
	pc, err := s.via.ListenUDP(ctx, s.c.Server)
	if err != nil {
		return nil, err
	}
	return &packetConn{PacketConn: pc, s: s, p: s.protocol(nil)}, nil
}

func (s *client) Close() error { return nil }

// ---------- TCP ----------

type streamConn struct {
	net.Conn
	s     *client
	p     protocol
	iv    []byte
	first []byte // the iv, until it is sent

	mu  sync.Mutex
	enc cipher.Stream

	dec     cipher.Stream
	raw     []byte // decrypted, but not a whole piece yet
	pending []byte
}

func (c *streamConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.p.seal(nil, p)
	if c.enc != nil {
		c.enc.XORKeyStream(out, out)
	}
	if c.first != nil {
		out = append(bytes.Clone(c.first), out...)
		c.first = nil
	}
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *streamConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.dec == nil && c.s.m.iv > 0 {
		iv := make([]byte, c.s.m.iv)
		if _, err := io.ReadFull(c.Conn, iv); err != nil {
			return 0, err
		}
		var err error
		if c.dec, err = c.s.m.open(c.s.key, iv, true); err != nil {
			return 0, err
		}
	}
	var b []byte
	for len(c.pending) == 0 {
		if b == nil {
			b = make([]byte, 16<<10)
		}
		n, err := c.Conn.Read(b)
		if n > 0 {
			if c.dec != nil {
				c.dec.XORKeyStream(b[:n], b[:n])
			}
			c.raw = append(c.raw, b[:n]...)
			var bad error
			if c.pending, c.raw, bad = c.p.open(c.raw); bad != nil {
				return 0, bad
			}
		}
		if err != nil && len(c.pending) == 0 {
			return 0, err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *streamConn) CloseWrite() error { return wire.CloseWrite(c.Conn) }

// ---------- UDP ----------

type packetConn struct {
	uni.PacketConn
	s *client
	p protocol
}

func (c *packetConn) WriteTo(p []byte, to uni.Target) (int, error) {
	b, err := wire.AppendHostPort(nil, wire.Socks, to)
	if err != nil {
		return 0, err
	}
	b = c.p.sealPacket(append(b, p...))
	if n := c.s.m.iv; n > 0 {
		out := make([]byte, n+len(b))
		_, _ = rand.Read(out[:n])
		enc, err := c.s.m.open(c.s.key, out[:n], false)
		if err != nil {
			return 0, err
		}
		enc.XORKeyStream(out[n:], b)
		b = out
	}
	if _, err := c.PacketConn.WriteTo(b, c.s.c.Server); err != nil {
		return 0, err
	}
	return len(p), nil
}

var errPacket = errors.New("ssr: bad packet")

func (c *packetConn) ReadFrom(p []byte) (int, uni.Target, error) {
	b := make([]byte, len(p)+400)
	for {
		n, _, err := c.PacketConn.ReadFrom(b)
		if err != nil {
			return 0, uni.Target{}, err
		}
		plain, err := c.open(b[:n])
		if err != nil {
			continue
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
	if n := c.s.m.iv; n > 0 {
		if len(b) < n {
			return nil, errPacket
		}
		dec, err := c.s.m.open(c.s.key, b[:n], true)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		dec.XORKeyStream(b, b)
	}
	return c.p.openPacket(b)
}
