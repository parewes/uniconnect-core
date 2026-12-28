package vless

// VLESS Encryption ("mlkem768x25519plus"), by RPRX. The handshake and the records follow proxy/vless/encryption of
// Xray-core (MPL-2.0). All the cryptography is that of the libraries: ML-KEM-768 and X25519 for the keys, BLAKE3 to derive
// them, AES-256-GCM or ChaCha20-Poly1305 for the data.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/sys/cpu"
	"lukechampine.com/blake3"

	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

// What an eavesdropper sees.
const (
	looksNative = iota // records of TLS 1.3 after a random beginning
	hidesKeys          // the keys of the handshake look random too
	looksRandom        // the headers of the records as well
)

const (
	overhead   = 16
	sizeSealed = 2 + overhead // a length
	mostData   = 8192         // in one record
)

var fastAES = cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ || cpu.ARM64.HasAES && cpu.ARM64.HasPMULL

// encryption is what "encryption" of a server says, and the ticket for a quick start.
type encryption struct {
	keys   []any // *ecdh.PublicKey or *mlkem.EncapsulationKey768: the server, and the relays before it
	raw    [][]byte
	hashes [][32]byte
	length int // of the key exchange with all of them
	mode   int
	quick  bool // 0-RTT
	pads   []chance
	gaps   []chance // milliseconds

	mu     sync.Mutex
	until  time.Time
	secret []byte
	ticket []byte
}

// chance: with this probability a number from the range, otherwise zero.
type chance struct{ percent, from, to int }

func (c chance) pick() int {
	if c.percent < mrand.IntN(100) {
		return 0
	}
	return min(c.from, c.to) + mrand.IntN(max(c.from, c.to)-min(c.from, c.to)+1)
}

// newEncryption reads "mlkem768x25519plus.native.0rtt.<padding.…>.<key.…>".
func newEncryption(text string) (*encryption, error) {
	s := strings.Split(text, ".")
	if len(s) < 4 || s[0] != "mlkem768x25519plus" {
		return nil, errors.New("unknown encryption")
	}
	e := &encryption{}
	var ok bool
	if e.mode, ok = map[string]int{"native": looksNative, "xorpub": hidesKeys, "random": looksRandom}[s[1]]; !ok {
		return nil, fmt.Errorf("unknown mode %q of the encryption", s[1])
	}
	switch s[2] {
	case "0rtt":
		e.quick = true
	case "1rtt":
	default:
		return nil, fmt.Errorf("unknown mode %q of the encryption", s[2])
	}
	padding := 0
	for _, part := range s[3:] {
		if len(part) < 20 {
			if len(e.keys) > 0 {
				return nil, errors.New("bad key of the encryption")
			}
			if err := e.pad(part, padding); err != nil {
				return nil, err
			}
			padding++
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			return nil, errors.New("bad key of the encryption")
		}
		var key any
		switch len(b) {
		case 32:
			key, err = ecdh.X25519().NewPublicKey(b)
			e.length += 32 + 32
		case mlkem.EncapsulationKeySize768:
			key, err = mlkem.NewEncapsulationKey768(b)
			e.length += mlkem.CiphertextSize768 + 32
		default:
			err = errors.New("")
		}
		if err != nil {
			return nil, errors.New("bad key of the encryption")
		}
		e.keys, e.raw, e.hashes = append(e.keys, key), append(e.raw, b), append(e.hashes, blake3.Sum256(b))
	}
	if len(e.keys) == 0 {
		return nil, errors.New("the encryption has no key")
	}
	e.length -= 32
	if padding == 0 {
		e.pads, e.gaps = []chance{{100, 111, 1111}, {50, 0, 3333}}, []chance{{75, 0, 111}}
	}
	most := 0
	for _, p := range e.pads {
		most += max(p.from, p.to)
	}
	if most > sizeSealed+65535 {
		return nil, errors.New("the padding of the encryption is too long")
	}
	return e, nil
}

// pad reads "100-111-1111": lengths and pauses take turns.
func (e *encryption) pad(s string, i int) error {
	bad := fmt.Errorf("bad padding %q of the encryption", s)
	x := strings.Split(s, "-")
	if len(x) < 3 {
		return bad
	}
	var n [3]int
	for j := range n {
		var err error
		if n[j], err = strconv.Atoi(x[j]); err != nil || n[j] < 0 {
			return bad
		}
	}
	if i == 0 && (n[0] < 100 || min(n[1], n[2]) < sizeSealed+overhead+1) {
		return bad
	}
	if c := (chance{n[0], n[1], n[2]}); i%2 == 0 {
		e.pads = append(e.pads, c)
	} else {
		e.gaps = append(e.gaps, c)
	}
	return nil
}

// counted is an AEAD whose nonce is the number of the record, from 1.
type counted struct {
	cipher.AEAD
	n [12]byte
}

func newCounted(context, key []byte, aesGCM bool) *counted {
	var k [32]byte
	blake3.DeriveKey(k[:], string(context), key)
	if aesGCM {
		b, _ := aes.NewCipher(k[:]) // the size is right
		a, _ := cipher.NewGCM(b)
		return &counted{AEAD: a}
	}
	a, _ := chacha20poly1305.New(k[:])
	return &counted{AEAD: a}
}

func (c *counted) next() []byte {
	for i := len(c.n) - 1; i >= 0; i-- {
		if c.n[i]++; c.n[i] != 0 {
			break
		}
	}
	return c.n[:]
}

func (c *counted) seal(to, b, extra []byte) []byte { return c.Seal(to, c.next(), b, extra) }

// open works in place.
func (c *counted) open(b, extra []byte) ([]byte, error) { return c.Open(b[:0], c.next(), b, extra) }

func keystream(key, iv []byte) cipher.Stream {
	var k [32]byte
	blake3.DeriveKey(k[:], "VLESS", key)
	b, _ := aes.NewCipher(k[:])
	return cipher.NewCTR(b, iv)
}

func number(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)) }

// relays makes the exchange of keys with the server and with whoever is before it.
func (e *encryption) relays(to, iv []byte) (shared []byte, err error) {
	var last cipher.Stream
	for i, key := range e.keys {
		n := 32
		switch k := key.(type) {
		case *ecdh.PublicKey:
			own, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return nil, err
			}
			copy(to, own.PublicKey().Bytes())
			if shared, err = own.ECDH(k); err != nil {
				return nil, err
			}
		case *mlkem.EncapsulationKey768:
			var sealed []byte
			shared, sealed = k.Encapsulate()
			n = copy(to, sealed)
		}
		if e.mode != looksNative {
			keystream(e.raw[i], iv).XORKeyStream(to[:n], to[:n])
		}
		if last != nil {
			last.XORKeyStream(to[:32], to[:32]) // nobody can put another relay here
		}
		if i == len(e.keys)-1 {
			break
		}
		last = keystream(shared, iv)
		last.XORKeyStream(to[n:n+32], e.hashes[i+1][:])
		to = to[n+32:]
	}
	return shared, nil
}

// client performs the handshake over c, or puts it off until the first data if there is a ticket.
func (e *encryption) client(ctx context.Context, c net.Conn) (*sealed, error) {
	s := &sealed{Conn: c, aes: fastAES}
	iv := make([]byte, 16, 16+e.length+sizeSealed+mlkem.EncapsulationKeySize768+32+overhead)
	_, _ = rand.Read(iv)
	hello := iv[:16+e.length]
	shared, err := e.relays(hello[16:], iv)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	first := newCounted(iv, shared, s.aes)

	if e.quick {
		e.mu.Lock()
		if time.Now().Before(e.until) {
			s.owner, s.secret = e, e.secret
			s.key = slices.Concat(e.secret, shared) // another one for every connection
			hello = first.seal(hello, number(32), nil)
			hello = first.seal(hello, e.ticket, nil)
			e.mu.Unlock()
			s.first = hello
			s.out = newCounted(hello[len(hello)-32:], s.key, s.aes)
			if e.mode == looksRandom {
				s.veil = &veil{Conn: c, out: keystream(s.key, iv), skipOut: len(hello), skipIn: 16}
			}
			return s, nil
		}
		e.mu.Unlock()
	}
	err = wire.Handshake(ctx, c, func() error { return e.exchange(s, first, hello, shared) })
	if err != nil {
		return nil, fmt.Errorf("encryption: %w", err)
	}
	return s, nil
}

func (e *encryption) exchange(s *sealed, first *counted, hello, shared []byte) error {
	iv := hello[:16]
	post, err := mlkem.GenerateKey768()
	if err != nil {
		return err
	}
	own, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	public := slices.Concat(post.EncapsulationKey().Bytes(), own.PublicKey().Bytes())
	hello = first.seal(hello, number(len(public)+overhead), nil)
	hello = first.seal(hello, public, nil)

	// the padding goes in pieces with pauses, so that the beginning of a connection never looks the same
	sizes, total := make([]int, len(e.pads)), 0
	for i, p := range e.pads {
		sizes[i] = p.pick()
		total += sizes[i]
	}
	sizes[0] += len(hello)
	hello = first.seal(hello, number(total-sizeSealed), nil)
	hello = first.seal(hello, make([]byte, total-sizeSealed-overhead), nil)
	for i, n := range sizes {
		if n > 0 {
			if _, err := s.Conn.Write(hello[:n]); err != nil {
				return err
			}
			hello = hello[n:]
		}
		if i < len(e.gaps) {
			time.Sleep(time.Duration(e.gaps[i].pick()) * time.Millisecond)
		}
	}

	answer := make([]byte, mlkem.CiphertextSize768+32+overhead+32+sizeSealed)
	if _, err := io.ReadFull(s.Conn, answer); err != nil {
		return err
	}
	keys, rest := answer[:mlkem.CiphertextSize768+32+overhead], answer[mlkem.CiphertextSize768+32+overhead:]
	if keys, err = first.Open(keys[:0], []byte(strings.Repeat("\xff", 12)), keys, nil); err != nil {
		return errors.New("the server has another key")
	}
	a, err := post.Decapsulate(keys[:mlkem.CiphertextSize768])
	if err != nil {
		return err
	}
	theirs, err := ecdh.X25519().NewPublicKey(keys[mlkem.CiphertextSize768:])
	if err != nil {
		return err
	}
	b, err := own.ECDH(theirs)
	if err != nil {
		return err
	}
	secret := slices.Concat(a, b)
	s.key = slices.Concat(secret, shared)
	s.out, s.in = newCounted(public, s.key, s.aes), newCounted(keys, s.key, s.aes)

	sealedTicket, size := rest[:32], rest[32:]
	ticket, err := s.in.open(sealedTicket, nil)
	if err != nil {
		return err
	}
	if seconds := int(binary.BigEndian.Uint16(ticket)); e.quick && seconds > 0 {
		e.mu.Lock()
		e.until, e.secret, e.ticket = time.Now().Add(time.Duration(seconds)*time.Second), secret, slices.Clone(ticket)
		e.mu.Unlock()
	}
	if size, err = s.in.open(size, nil); err != nil {
		return err
	}
	s.padding = int(binary.BigEndian.Uint16(size))
	if e.mode == looksRandom {
		s.veil = &veil{Conn: s.Conn, out: keystream(s.key, iv), in: keystream(s.key, ticket), skipIn: s.padding}
	}
	return nil
}

// sealed is a connection inside of the encryption: records with the header of TLS 1.3.
type sealed struct {
	net.Conn
	aes  bool
	key  []byte
	veil *veil

	mu    sync.Mutex // of the writer
	first []byte     // goes with the first data
	out   *counted

	in      *counted // nil: the answer begins with 16 bytes to derive it from
	padding int      // still to come before the first record
	left    []byte   // of the last record
	owner   *encryption
	secret  []byte // of the ticket, until the server has accepted it
}

// under is what carries the records.
func (s *sealed) under() net.Conn {
	if s.veil != nil {
		return s.veil
	}
	return s.Conn
}

func (s *sealed) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sent := 0
	for sent < len(p) {
		n := min(len(p)-sent, mostData)
		b := wire.Buffer(len(s.first) + 5 + n + overhead)
		out := append(b[:0], s.first...)
		at := len(out)
		out = binary.BigEndian.AppendUint16(append(out, 23, 3, 3), uint16(n+overhead))
		out = s.out.seal(out, p[sent:sent+n], out[at:at+5])
		if s.veil != nil {
			s.veil.hide(out)
		}
		_, err := s.Conn.Write(out)
		wire.Release(b)
		if s.first = nil; err != nil {
			return sent, err
		}
		sent += n
	}
	return sent, nil
}

func (s *sealed) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	from := s.under()
	if s.in == nil {
		var seed [16]byte
		if _, err := io.ReadFull(from, seed[:]); err != nil {
			return 0, err
		}
		s.in = newCounted(seed[:], s.key, s.aes)
		if s.veil != nil {
			s.veil.in = keystream(s.key, seed[:])
		}
	}
	if s.padding > 0 {
		b := make([]byte, s.padding)
		if _, err := io.ReadFull(from, b); err != nil {
			return 0, err
		}
		if _, err := s.in.open(b, nil); err != nil {
			return 0, err
		}
		s.padding = 0
	}
	for len(s.left) == 0 {
		var h [5]byte
		if _, err := io.ReadFull(from, h[:]); err != nil {
			return 0, err
		}
		n, ok := recordSize(h[:])
		if !ok {
			if s.owner != nil { // the server does not know the ticket and has sent noise
				s.owner.forget(s.secret)
				return 0, errors.New("vless: the ticket of the encryption is no longer good, the next connection will have a new one")
			}
			return 0, errors.New("vless: this is not a record of the encryption")
		}
		s.owner = nil
		b := make([]byte, n)
		if _, err := io.ReadFull(from, b); err != nil {
			return 0, err
		}
		var err error
		if s.left, err = s.in.open(b, h[:]); err != nil {
			return 0, err
		}
	}
	n := copy(p, s.left)
	s.left = s.left[n:]
	return n, nil
}

// rest gives away what has been read and decrypted, but not taken: what comes after it is not for this layer.
func (s *sealed) rest() []byte {
	b := s.left
	s.left = nil
	return b
}

func (s *sealed) CloseWrite() error { return wire.CloseWrite(s.Conn) }

func (e *encryption) forget(secret []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if slices.Equal(e.secret, secret) {
		e.until = time.Time{}
	}
}

// recordSize: 17 to 16640 bytes follow the header.
func recordSize(h []byte) (n int, ok bool) {
	n = int(binary.BigEndian.Uint16(h[3:]))
	if h[0] != 23 || h[1] != 3 || h[2] != 3 {
		return 0, false
	}
	return n, n > overhead && n <= 16640
}

// veil makes the headers of the records look random, too. The records themselves pass as they are.
type veil struct {
	net.Conn
	out, in           cipher.Stream
	skipOut, skipIn   int // bytes that are not headers
	headerOut, header []byte
}

// hide works in place.
func (v *veil) hide(b []byte) {
	v.skipOut, v.headerOut = walk(b, v.skipOut, v.headerOut, func(p []byte) (plain []byte) {
		plain = slices.Clone(p)
		v.out.XORKeyStream(p, p)
		return
	})
}

// walk goes from header to header; header is the beginning of one from the last time.
func walk(b []byte, skip int, header []byte, change func(p []byte) (plain []byte)) (int, []byte) {
	for {
		if len(b) <= skip {
			return skip - len(b), header
		}
		b, skip = b[skip:], 0
		n := min(len(b), 5-len(header))
		header = append(header, change(b[:n])...)
		if len(header) < 5 {
			return 0, header
		}
		skip, _ = recordSize(header)
		header, b = header[:0], b[n:]
	}
}

func (v *veil) Write(p []byte) (int, error) {
	b := wire.Buffer(len(p))
	defer wire.Release(b)
	copy(b, p)
	v.hide(b)
	return v.Conn.Write(b)
}

func (v *veil) Read(p []byte) (int, error) {
	n, err := v.Conn.Read(p)
	v.skipIn, v.header = walk(p[:n], v.skipIn, v.header, func(p []byte) []byte {
		v.in.XORKeyStream(p, p)
		return p
	})
	return n, err
}

func (v *veil) CloseWrite() error { return wire.CloseWrite(v.Conn) }
