// Package sudoku is the client of Sudoku (https://github.com/SUDOKU-ASCII/sudoku): encrypted records whose bytes are written
// as clues of 4x4 sudokus, so that they look like text or have an entropy unlike that of encryption. The tables (package
// table) and the records (package record) are taken from mihomo.
package sudoku

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"filippo.io/edwards25519"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/browser"
	"github.com/parewes/uniconnect-core/v2/uni/proto/sudoku/record"
	"github.com/parewes/uniconnect-core/v2/uni/proto/sudoku/table"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

type Config struct {
	Server uni.Target
	Key    string
	Method string // chacha20-poly1305 by default, aes-128-gcm, none
	// TableType: prefer_entropy, prefer_ascii, up_ascii_down_entropy, up_entropy_down_ascii.
	TableType string
	Tables    []string // custom layouts like "xpxvvpvv"; one of them is taken for every connection
	// PaddingMin and PaddingMax: so many percent of the bytes mean nothing.
	PaddingMin, PaddingMax int
	Packed                 bool // the server sends more in fewer bytes
	Mask                   bool // a false HTTP request goes first
	PathRoot               string
}

type client struct {
	c      Config
	via    uni.Dialer
	seed   string
	who    [8]byte
	tables []*table.Table
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	fail := func(err error) (uni.Outbound, error) { return nil, fmt.Errorf("sudoku: %w", err) }
	c.Key = strings.TrimSpace(c.Key)
	if c.Key == "" {
		return fail(errors.New("empty key"))
	}
	switch c.Method = strings.ToLower(c.Method); c.Method {
	case "":
		c.Method = "chacha20-poly1305"
	case "chacha20-poly1305", "aes-128-gcm", "none":
	default:
		return fail(fmt.Errorf("unknown method %q", c.Method))
	}
	if c.PaddingMin < 0 || c.PaddingMax > 100 || c.PaddingMin > c.PaddingMax {
		return fail(fmt.Errorf("bad padding %d–%d", c.PaddingMin, c.PaddingMax))
	}
	s := &client{c: c, via: via, seed: seedOf(c.Key)}
	raw := []byte(c.Key)
	if b, err := hex.DecodeString(c.Key); err == nil && len(b) > 0 {
		raw = b
	}
	sum := sha256.Sum256(raw)
	copy(s.who[:], sum[:])
	if len(c.Tables) == 0 {
		c.Tables = []string{""}
	}
	for _, pattern := range c.Tables {
		t, err := table.NewTableWithCustom(s.seed, c.TableType, strings.TrimSpace(pattern))
		if err != nil {
			return fail(err)
		}
		s.tables = append(s.tables, t)
	}
	return s, nil
}

// seedOf is the same for the private key of a client and the public key of its server. A private key is tried first, as
// the program of the authors does: half of them look like a public key too, and hardly any public key is a private one.
func seedOf(key string) string {
	if p, err := record.RecoverPublicKey(key); err == nil {
		return record.EncodePoint(p)
	}
	if b, err := hex.DecodeString(key); err == nil && len(b) == 32 {
		if p, err := new(edwards25519.Point).SetBytes(b); err == nil {
			return record.EncodePoint(p)
		}
	}
	return key
}

// ---------- handshake ----------

const (
	msgClientHello = 0x01
	msgServerHello = 0x02
	msgOpenTCP     = 0x10
	msgUDP         = 0x12

	features = 1 | 2 | 4 | 16
)

func message(kind byte, p []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{'k', 'i', 'p', kind}, uint16(len(p))), p...)
}

func readMessage(r io.Reader) (kind byte, p []byte, err error) {
	var h [6]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	if string(h[:3]) != "kip" {
		return 0, nil, errors.New("sudoku: the server does not understand: are the key and the table right?")
	}
	p = make([]byte, binary.BigEndian.Uint16(h[4:]))
	_, err = io.ReadFull(r, p)
	return h[3], p, err
}

func expand(key []byte, info string) []byte {
	b, err := hkdf.Expand(sha256.New, key, info, 32)
	if err != nil {
		panic(err) // the size is right
	}
	return b
}

// halves reads and writes in different ways over one connection.
type halves struct {
	net.Conn
	r io.Reader
	w io.Writer
}

func (h *halves) Read(p []byte) (int, error)  { return h.r.Read(p) }
func (h *halves) Write(p []byte) (int, error) { return h.w.Write(p) }
func (h *halves) CloseWrite() error           { return wire.CloseWrite(h.Conn) }

func (s *client) connect(ctx context.Context) (net.Conn, error) {
	raw, err := s.via.DialTCP(ctx, s.c.Server)
	if err != nil {
		return nil, err
	}
	t := s.tables[mrand.IntN(len(s.tables))]
	up := table.NewConn(raw, t, s.c.PaddingMin, s.c.PaddingMax, false)
	down := t
	if other := t.OppositeDirection(); other != nil {
		down = other
	}
	var c net.Conn = up
	switch {
	case s.c.Packed:
		c = &halves{raw, table.NewPackedConn(raw, down, s.c.PaddingMin, s.c.PaddingMax), up}
	case down != t:
		c = &halves{raw, table.NewConn(raw, down, s.c.PaddingMin, s.c.PaddingMax, false), up}
	}
	psk := sha256.Sum256([]byte(s.seed))
	rc, err := record.NewRecordConn(c, s.c.Method, expand(psk[:], "sudoku-psk-c2s"), expand(psk[:], "sudoku-psk-s2c"))
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("sudoku: %w", err)
	}
	return rc, wire.Handshake(ctx, raw, func() error {
		if s.c.Mask {
			if _, err := raw.Write(s.mask()); err != nil {
				return err
			}
		}
		return s.hello(rc, psk[:], t)
	})
}

func (s *client) hello(c *record.RecordConn, psk []byte, t *table.Table) error {
	own, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	b := binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()))
	b = append(append(append(b, s.who[:]...), nonce[:]...), own.PublicKey().Bytes()...)
	b = binary.BigEndian.AppendUint32(b, features)
	if len(s.tables) > 1 {
		b = binary.BigEndian.AppendUint32(b, t.Hint())
	}
	if _, err := c.Write(message(msgClientHello, b)); err != nil {
		return err
	}
	kind, a, err := readMessage(c)
	if err != nil {
		return err
	}
	if kind != msgServerHello || len(a) != 16+32+4 || !bytes.Equal(a[:16], nonce[:]) {
		return errors.New("sudoku: bad answer of the server")
	}
	theirs, err := ecdh.X25519().NewPublicKey(a[16:48])
	if err != nil {
		return err
	}
	shared, err := own.ECDH(theirs)
	if err != nil {
		return err
	}
	key, err := hkdf.Extract(sha256.New, append(shared, nonce[:]...), psk)
	if err != nil {
		return err
	}
	return c.Rekey(expand(key, "sudoku-session-c2s"), expand(key, "sudoku-session-s2c"))
}

var (
	pages = []string{"/api/v1/upload", "/data/sync", "/uploads/raw", "/api/report", "/feed/update", "/v2/events", "/v1/telemetry", "/session", "/stream", "/ws"}
	kinds = []string{"application/octet-stream", "application/x-protobuf", "application/json"}
)

// mask is the head of a request that nobody answers.
func (s *client) mask() []byte {
	path := pages[mrand.IntN(len(pages))]
	if root := strings.Trim(s.c.PathRoot, "/"); root != "" {
		path = "/" + root + path
	}
	h := http.Header{}
	b := &bytes.Buffer{}
	if mrand.IntN(5) == 0 {
		browser.Headers(h, browser.WebSocket)
		var key [16]byte
		_, _ = rand.Read(key[:])
		h.Set("Upgrade", "websocket")
		h.Set("Connection", "Upgrade")
		h.Set("Sec-WebSocket-Version", "13")
		h.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(key[:]))
		h.Set("Origin", "https://"+s.c.Server.Name())
		fmt.Fprintf(b, "GET %s HTTP/1.1\r\n", path)
	} else {
		browser.Headers(h, browser.Fetch)
		h.Set("Connection", "keep-alive")
		h.Set("Content-Type", kinds[mrand.IntN(len(kinds))])
		h.Set("Content-Length", fmt.Sprint(4<<10+mrand.IntN(10<<20)))
		fmt.Fprintf(b, "POST %s HTTP/1.1\r\n", path)
	}
	fmt.Fprintf(b, "Host: %s\r\n", s.c.Server)
	_ = h.Write(b)
	b.WriteString("\r\n")
	return b.Bytes()
}

// ---------- requests ----------

func (s *client) request(ctx context.Context, b []byte) (net.Conn, error) {
	c, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := c.Write(b); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func (s *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	addr, err := wire.AppendHostPort(nil, wire.Socks, to)
	if err != nil {
		return nil, err
	}
	return s.request(ctx, message(msgOpenTCP, addr))
}

func (s *client) ListenUDP(ctx context.Context, _ uni.Target) (uni.PacketConn, error) {
	c, err := s.request(ctx, message(msgUDP, nil))
	if err != nil {
		return nil, err
	}
	return &packets{c: c}, nil
}

func (s *client) Close() error { return nil }

// packets: size of the address, size of the data, both.
type packets struct {
	c  net.Conn
	mu sync.Mutex
}

func (p *packets) WriteTo(b []byte, to uni.Target) (int, error) {
	if len(b) > 0xffff {
		return 0, errors.New("sudoku: the packet is too long")
	}
	out, err := wire.AppendHostPort(make([]byte, 4, 4+260+len(b)), wire.Socks, to)
	if err != nil {
		return 0, err
	}
	binary.BigEndian.PutUint16(out, uint16(len(out)-4))
	binary.BigEndian.PutUint16(out[2:], uint16(len(b)))
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.c.Write(append(out, b...)); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *packets) ReadFrom(b []byte) (int, uni.Target, error) {
	for {
		var h [4]byte
		if _, err := io.ReadFull(p.c, h[:]); err != nil {
			return 0, uni.Target{}, err
		}
		n := int(binary.BigEndian.Uint16(h[:]))
		x := make([]byte, n+int(binary.BigEndian.Uint16(h[2:])))
		if _, err := io.ReadFull(p.c, x); err != nil {
			return 0, uni.Target{}, err
		}
		from, err := wire.ReadHostPort(bytes.NewReader(x[:n]), wire.Socks)
		if err != nil {
			continue
		}
		return copy(b, x[n:]), from, nil
	}
}

func (p *packets) SetReadDeadline(t time.Time) error { return p.c.SetReadDeadline(t) }
func (p *packets) Close() error                      { return p.c.Close() }
