package ssr

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/adler32"
	"hash/crc32"
	"math"
	mrand "math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni/proto/ss"
)

// protocol signs the data of one connection. It is used by one writer and one reader.
type protocol interface {
	seal(out, p []byte) []byte
	// open takes the whole pieces out of raw and returns the data in them and the rest.
	open(raw []byte) (data, rest []byte, err error)
	sealPacket(p []byte) []byte
	openPacket(p []byte) ([]byte, error)
}

var errDamaged = errors.New("ssr: damaged data: are the password, the protocol and its parameter right?")

type origin struct{}

func (origin) seal(out, p []byte) []byte                      { return append(out, p...) }
func (origin) open(raw []byte) (data, rest []byte, err error) { return raw, nil, nil }
func (origin) sealPacket(p []byte) []byte                     { return p }
func (origin) openPacket(p []byte) ([]byte, error)            { return p, nil }

// numbers are given to connections: the server remembers them and does not accept one twice.
type numbers struct {
	mu     sync.Mutex
	client [4]byte
	last   uint32
}

func (n *numbers) next() (b [12]byte) { // time, client, connection
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.last == 0 || n.last > 0xff000000 {
		_, _ = rand.Read(n.client[:])
		n.last = mrand.Uint32() & 0xffffff
	}
	n.last++
	copy(b[4:], n.client[:])
	binary.LittleEndian.PutUint32(b[8:], n.last)
	return
}

func stamp(b *[12]byte) []byte {
	binary.LittleEndian.PutUint32(b[:], uint32(time.Now().Unix()))
	return b[:]
}

type user struct {
	id  [4]byte
	key []byte
}

func (s *client) user(digest func([]byte) []byte) (u user, err error) {
	id, key, ok := strings.Cut(s.c.ProtocolParam, ":")
	if !ok {
		_, _ = rand.Read(u.id[:])
		u.key = s.key
		return
	}
	n, err := strconv.ParseUint(id, 10, 32)
	if err != nil {
		return u, errors.New("ssr: the protocol parameter is \"number of the user:password\"")
	}
	binary.LittleEndian.PutUint32(u.id[:], uint32(n))
	key, _, _ = strings.Cut(key, ":")
	if u.key = []byte(key); digest != nil {
		u.key = digest(u.key)
	}
	return
}

func (s *client) pickProtocol(overhead int) error {
	n := &numbers{}
	md, sha := func(b []byte) []byte { x := md5.Sum(b); return x[:] }, func(b []byte) []byte { x := sha1.Sum(b); return x[:] }
	signed := func(name string, h func() hash.Hash, digest func([]byte) []byte) error {
		u, err := s.user(digest)
		s.protocol = func(iv []byte) protocol {
			return &aes128{name: name, h: h, key: s.key, iv: iv, user: u, number: n.next(), overhead: overhead + 9, sent: 1, got: 1}
		}
		return err
	}
	chain := func(name string, b bool) error {
		u, err := s.user(nil)
		s.protocol = func(iv []byte) protocol {
			c := &chain{name: name, key: s.key, iv: iv, user: u, number: n.next(), overhead: overhead + 4, sent: 1, got: 1}
			if b {
				c.plan()
			}
			return c
		}
		return err
	}
	switch name := strings.TrimSuffix(strings.ToLower(s.c.Protocol), "_compatible"); name {
	case "", "origin":
		s.protocol = func([]byte) protocol { return origin{} }
	case "auth_sha1_v4":
		s.protocol = func(iv []byte) protocol { return &sha1v4{key: s.key, iv: iv, number: n.next()} }
	case "auth_aes128_md5":
		return signed(name, md5.New, md)
	case "auth_aes128_sha1":
		return signed(name, sha1.New, sha)
	case "auth_chain_a":
		return chain(name, false)
	case "auth_chain_b":
		return chain(name, true)
	default:
		return fmt.Errorf("ssr: unknown protocol %q", s.c.Protocol)
	}
	return nil
}

func mac(h func() hash.Hash, key []byte, data ...[]byte) []byte {
	m := hmac.New(h, key)
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)
}

func random(out []byte, n int) []byte {
	i := len(out)
	out = append(out, make([]byte, n)...)
	_, _ = rand.Read(out[i:])
	return out
}

// headSize is how much of the first data goes with the login: the address and a little more.
func headSize(b []byte) int {
	n := 30
	if len(b) >= 2 {
		switch b[0] & 7 {
		case 1:
			n = 7
		case 3:
			n = 4 + int(b[1])
		case 4:
			n = 19
		}
	}
	return min(n+mrand.IntN(32), len(b))
}

func join(b ...[]byte) []byte { return slices.Concat(b...) }

// filler: its size, then random bytes.
func filler(out []byte, n int, order binary.AppendByteOrder) []byte {
	if n < 128 {
		return random(append(out, byte(n+1)), n)
	}
	return random(order.AppendUint16(append(out, 255), uint16(n+3)), n)
}

func fillerSize(n int) int {
	if n < 128 {
		return 1 + n
	}
	return 3 + n
}

// ---------- auth_sha1_v4 ----------

type sha1v4 struct {
	key, iv []byte
	number  [12]byte
	begun   bool
}

func (a *sha1v4) filler(size int) int {
	switch {
	case size > 1200:
		return 0
	case size > 400:
		return mrand.IntN(256)
	}
	return mrand.IntN(512)
}

func (a *sha1v4) seal(out, p []byte) []byte {
	if !a.begun {
		a.begun = true
		n := headSize(p)
		fill := a.filler(12 + n)
		size := binary.BigEndian.AppendUint16(nil, uint16(2+4+fillerSize(fill)+12+n+10))
		out = append(out, size...)
		out = binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(join(size, []byte("auth_sha1_v4"), a.key)))
		out = filler(out, fill, binary.BigEndian)
		out = append(append(out, stamp(&a.number)...), p[:n]...)
		out = append(out, mac(sha1.New, join(a.iv, a.key), out)[:10]...)
		p = p[n:]
	}
	for len(p) > 0 {
		n := min(len(p), 8100)
		fill, from := a.filler(n), len(out)
		out = binary.BigEndian.AppendUint16(out, uint16(2+2+fillerSize(fill)+n+4))
		out = binary.LittleEndian.AppendUint16(out, uint16(crc32.ChecksumIEEE(out[from:])))
		out = append(filler(out, fill, binary.BigEndian), p[:n]...)
		out = binary.LittleEndian.AppendUint32(out, adler32.Checksum(out[from:]))
		p = p[n:]
	}
	return out
}

func skipFiller(b []byte, order binary.ByteOrder) (int, bool) {
	if n := int(b[4]); n < 255 {
		return 4 + n, 4+n <= len(b)
	}
	n := 4 + int(order.Uint16(b[5:]))
	return n, n <= len(b)
}

func (a *sha1v4) open(raw []byte) (data, rest []byte, err error) {
	for len(raw) > 4 {
		if uint16(crc32.ChecksumIEEE(raw[:2])) != binary.LittleEndian.Uint16(raw[2:]) {
			return data, nil, errDamaged
		}
		size := int(binary.BigEndian.Uint16(raw))
		if size >= 8192 || size < 9 {
			return data, nil, errDamaged
		}
		if size > len(raw) {
			break
		}
		piece := raw[:size-4]
		from, ok := skipFiller(piece, binary.BigEndian)
		if !ok || adler32.Checksum(piece) != binary.LittleEndian.Uint32(raw[size-4:]) {
			return data, nil, errDamaged
		}
		data, raw = append(data, piece[from:]...), raw[size:]
	}
	return data, raw, nil
}

func (a *sha1v4) sealPacket(p []byte) []byte          { return p }
func (a *sha1v4) openPacket(p []byte) ([]byte, error) { return p, nil }

// ---------- auth_aes128_* ----------

type aes128 struct {
	name      string
	h         func() hash.Hash
	key, iv   []byte
	user      user
	number    [12]byte
	overhead  int
	begun     bool
	sent, got uint32
}

// login is the time and the numbers, encrypted with the key of the user.
func login(name string, u user, number *[12]byte, a, b int) []byte {
	out := binary.LittleEndian.AppendUint16(bytes.Clone(stamp(number)), uint16(a))
	out = binary.LittleEndian.AppendUint16(out, uint16(b))
	k, err := aes.NewCipher(ss.PasswordKey(base64.StdEncoding.EncodeToString(u.key)+name, 16))
	if err != nil {
		panic(err) // the length is right
	}
	cipher.NewCBCEncrypter(k, make([]byte, 16)).CryptBlocks(out, out)
	return out
}

func trapezoid(most int, d float64) int {
	x := mrand.Float64()
	if d != 0 {
		a := 1 - d
		x = (math.Sqrt(a*a+4*d*x) - a) / (2 * d)
	}
	return int(x * float64(most))
}

func (a *aes128) filler(size, all int) int {
	if all >= 32<<10-a.overhead {
		return 0
	}
	left := 1460 - size - 9
	switch {
	case left == 0:
		return 0
	case left <= -1460:
		return mrand.IntN(32)
	case left < 0:
		return trapezoid(left+1460, -0.3)
	case size > 900:
		return mrand.IntN(left)
	}
	return trapezoid(left, -0.3)
}

func numbered(key []byte, n uint32) []byte {
	return binary.LittleEndian.AppendUint32(bytes.Clone(key), n)
}

func (a *aes128) seal(out, p []byte) []byte {
	all := len(p)
	if !a.begun {
		a.begun = true
		n := headSize(p)
		most := 1024
		if n > 400 {
			most = 512
		}
		fill := mrand.IntN(most)
		key := join(a.iv, a.key)
		out = append(out, byte(mrand.IntN(256)))
		out = append(out, mac(a.h, key, out)[:6]...)
		who := append(a.user.id[:4:4], login(a.name, a.user, &a.number, 7+4+16+4+fill+n+4, fill)...)
		out = append(append(out, who...), mac(a.h, key, who)[:4]...)
		out = append(random(out, fill), p[:n]...)
		out = append(out, mac(a.h, a.user.key, out)[:4]...)
		p = p[n:]
	}
	for len(p) > 0 {
		n := min(len(p), 8100)
		fill, from := a.filler(n, all), len(out)
		key := numbered(a.user.key, a.sent)
		a.sent++
		out = binary.LittleEndian.AppendUint16(out, uint16(2+2+fillerSize(fill)+n+4))
		out = append(out, mac(a.h, key, out[from:])[:2]...)
		out = append(filler(out, fill, binary.LittleEndian), p[:n]...)
		out = append(out, mac(a.h, key, out[from:])[:4]...)
		p = p[n:]
	}
	return out
}

func (a *aes128) open(raw []byte) (data, rest []byte, err error) {
	for len(raw) > 4 {
		key := numbered(a.user.key, a.got)
		if !bytes.Equal(mac(a.h, key, raw[:2])[:2], raw[2:4]) {
			return data, nil, errDamaged
		}
		size := int(binary.LittleEndian.Uint16(raw))
		if size >= 8192 || size < 9 {
			return data, nil, errDamaged
		}
		if size > len(raw) {
			break
		}
		piece := raw[:size-4]
		from, ok := skipFiller(piece, binary.LittleEndian)
		if !ok || !bytes.Equal(mac(a.h, key, piece)[:4], raw[size-4:size]) {
			return data, nil, errDamaged
		}
		a.got++
		data, raw = append(data, piece[from:]...), raw[size:]
	}
	return data, raw, nil
}

func (a *aes128) sealPacket(p []byte) []byte {
	p = append(p, a.user.id[:]...)
	return append(p, mac(a.h, a.user.key, p)[:4]...)
}

func (a *aes128) openPacket(p []byte) ([]byte, error) {
	n := len(p) - 4
	if n < 0 || !bytes.Equal(mac(a.h, a.key, p[:n])[:4], p[n:]) {
		return nil, errPacket
	}
	return p[:n], nil
}

// ---------- auth_chain_* ----------

// xorshift is a generator that both sides run with the same seeds.
type xorshift [2]uint64

func (r *xorshift) next() uint64 {
	x, y := r[0], r[1]
	x ^= x << 23
	x ^= y ^ x>>17 ^ y>>26
	r[0], r[1] = y, x
	return x + y
}

func (r *xorshift) seed(b []byte) {
	var full [16]byte
	copy(full[:], b)
	r[0], r[1] = binary.LittleEndian.Uint64(full[:]), binary.LittleEndian.Uint64(full[8:])
}

func (r *xorshift) seedFor(b []byte, size int) {
	b = bytes.Clone(b)
	binary.LittleEndian.PutUint16(b, uint16(size))
	r.seed(b)
	for range 4 {
		r.next()
	}
}

type chain struct {
	name       string
	key, iv    []byte
	user       user
	number     [12]byte
	overhead   int
	begun      bool
	sent, got  uint32
	mine       []byte // hash of the last piece, each way
	theirs     []byte
	enc, dec   *rc4.Cipher
	up, down   xorshift
	near, more []int // sizes of auth_chain_b
}

// plan are the sizes that auth_chain_b prefers: they depend on the key.
func (a *chain) plan() {
	var r xorshift
	r.seed(a.key)
	list := func(n uint64) (out []int) {
		for range n {
			out = append(out, int(r.next()%2340%2040%1440))
		}
		slices.Sort(out)
		return
	}
	a.near = list(r.next()%8 + 4)
	a.more = list(r.next()%16 + 8)
}

func (a *chain) filler(size int, last []byte, r *xorshift) int {
	if size > 1440 || a.near != nil && size == 1440 {
		return 0
	}
	r.seedFor(last, size)
	if a.near != nil {
		full := size + a.overhead
		i, _ := slices.BinarySearch(a.near, full)
		if i += int(r.next() % uint64(len(a.near))); i < len(a.near) {
			return a.near[i] - full
		}
		first, _ := slices.BinarySearch(a.more, full)
		if i = first + int(r.next()%uint64(len(a.more))); i < len(a.more) {
			return a.more[i] - full
		}
		if i < first+len(a.more)-1 {
			return 0
		}
	}
	switch {
	case size > 1300:
		return int(r.next() % 31)
	case size > 900:
		return int(r.next() % 127)
	case size > 400:
		return int(r.next() % 521)
	}
	return int(r.next() % 1021)
}

// where the data begins inside of the random bytes
func where(fill int, r *xorshift) int { return int(int64(r.next()%8589934609) % int64(fill)) }

func (a *chain) cipher(last []byte) *rc4.Cipher {
	c, err := rc4.NewCipher(ss.PasswordKey(base64.StdEncoding.EncodeToString(a.user.key)+base64.StdEncoding.EncodeToString(last), 16))
	if err != nil {
		panic(err)
	}
	return c
}

func (a *chain) piece(out, p []byte) []byte {
	p = bytes.Clone(p)
	a.enc.XORKeyStream(p, p)
	from := len(out)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(p))^binary.LittleEndian.Uint16(a.mine[14:]))
	fill := a.filler(len(p), a.mine, &a.up)
	switch {
	case len(p) == 0 || fill == 0:
		out = random(append(out, p...), fill)
	default:
		at := where(fill, &a.up)
		out = random(append(random(out, at), p...), fill-at)
	}
	a.mine = mac(md5.New, numbered(a.user.key, a.sent), out[from:])
	a.sent++
	return append(out, a.mine[:2]...)
}

func (a *chain) seal(out, p []byte) []byte {
	if !a.begun {
		a.begun = true
		n := headSize(p)
		out = random(out, 4)
		a.mine = mac(md5.New, join(a.iv, a.key), out)
		a.enc, a.dec = a.cipher(a.mine), a.cipher(a.mine)
		out = append(out, a.mine[:8]...)
		who := binary.LittleEndian.AppendUint32(nil, binary.LittleEndian.Uint32(a.user.id[:])^binary.LittleEndian.Uint32(a.mine[8:]))
		who = append(who, login(a.name, a.user, &a.number, a.overhead, 0)...)
		a.theirs = mac(md5.New, a.user.key, who)
		out = append(append(out, who...), a.theirs[:4]...)
		out = a.piece(out, p[:n])
		p = p[n:]
	}
	for len(p) > 0 {
		n := min(len(p), 2800)
		out = a.piece(out, p[:n])
		p = p[n:]
	}
	return out
}

func (a *chain) open(raw []byte) (data, rest []byte, err error) {
	for len(raw) > 4 {
		if a.theirs == nil {
			return data, nil, errDamaged // an answer before the question
		}
		size := int(binary.LittleEndian.Uint16(raw) ^ binary.LittleEndian.Uint16(a.theirs[14:]))
		fill := a.filler(size, a.theirs, &a.down)
		all := size + fill
		if all >= 4096 {
			return data, nil, errDamaged
		}
		if 4+all > len(raw) {
			break // the generator is seeded anew next time
		}
		sum := mac(md5.New, numbered(a.user.key, a.got), raw[:2+all])
		if !bytes.Equal(sum[:2], raw[2+all:4+all]) {
			return data, nil, errDamaged
		}
		a.theirs = sum
		from := 2
		if size > 0 && fill > 0 {
			from += where(fill, &a.down)
		}
		piece := raw[from : from+size]
		a.dec.XORKeyStream(piece, piece)
		if a.got == 1 { // the server says how long its packets are
			if size < 2 {
				return data, nil, errDamaged
			}
			piece = piece[2:]
		}
		a.got++
		data, raw = append(data, piece...), raw[4+all:]
	}
	return data, raw, nil
}

func (a *chain) sealPacket(p []byte) []byte {
	var salt [3]byte
	_, _ = rand.Read(salt[:])
	sum := mac(md5.New, a.key, salt[:])
	var r xorshift
	r.seed(sum)
	p = bytes.Clone(p)
	a.cipher(sum).XORKeyStream(p, p)
	p = append(random(p, int(r.next()%127)), salt[:]...)
	p = binary.LittleEndian.AppendUint32(p, binary.LittleEndian.Uint32(a.user.id[:])^binary.LittleEndian.Uint32(sum))
	return append(p, mac(md5.New, a.user.key, p)[0])
}

func (a *chain) openPacket(p []byte) ([]byte, error) {
	n := len(p)
	if n < 9 || mac(md5.New, a.user.key, p[:n-1])[0] != p[n-1] {
		return nil, errPacket
	}
	sum := mac(md5.New, a.key, p[n-8:n-1])
	var r xorshift
	r.seed(sum)
	size := n - 8 - int(r.next()%127)
	if size < 0 {
		return nil, errPacket
	}
	a.cipher(sum).XORKeyStream(p[:size], p[:size])
	return p[:size], nil
}
