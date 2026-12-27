package snell

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	mrand "math/rand/v2"
	"net"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	saltSize  = 16
	tagSize   = 16
	maxRecord = 0x3fff // versions 1 to 5
)

// box seals and opens with a counter as the nonce.
type box struct {
	cipher.AEAD
	nonce [12]byte
}

func (b *box) next() {
	for i := range b.nonce {
		if b.nonce[i]++; b.nonce[i] != 0 {
			return
		}
	}
}

func (b *box) seal(dst, plain, more []byte) []byte {
	dst = b.Seal(dst, b.nonce[:], plain, more)
	b.next()
	return dst
}

func (b *box) open(sealed, more []byte) ([]byte, error) {
	out, err := b.Open(sealed[:0], b.nonce[:], sealed, more)
	b.next()
	return out, err
}

func newBox(psk, salt []byte, chacha bool) (*box, error) {
	key := argon2.IDKey(psk, salt, 3, 8, 1, 32)
	if chacha {
		a, err := chacha20poly1305.New(key)
		return &box{AEAD: a}, err
	}
	k, err := aes.NewCipher(key[:16])
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(k)
	return &box{AEAD: a}, err
}

// sealed is what the framings have in common.
type sealed struct {
	c      net.Conn
	psk    []byte
	chacha bool
	r, w   *box
	salt   []byte // to be sent
}

func (s *sealed) writer() (err error) {
	if s.w == nil {
		s.salt = make([]byte, saltSize)
		_, _ = rand.Read(s.salt)
		s.w, err = newBox(s.psk, s.salt, s.chacha)
	}
	return
}

func (s *sealed) takeSalt() []byte {
	b := s.salt
	s.salt = nil
	return b
}

func (s *sealed) reader() error {
	if s.r != nil {
		return nil
	}
	salt := make([]byte, saltSize)
	_, err := io.ReadFull(s.c, salt)
	if err == nil {
		s.r, err = newBox(s.psk, salt, s.chacha)
	}
	return err
}

func (s *sealed) piece(size int, more []byte) ([]byte, error) {
	b := make([]byte, size+tagSize)
	if _, err := io.ReadFull(s.c, b); err != nil {
		return nil, err
	}
	return s.r.open(b, more)
}

// ---------- versions 1 to 3: like Shadowsocks ----------

type old struct{ sealed }

func newOld(c net.Conn, psk []byte, chacha bool) framer {
	return &old{sealed{c: c, psk: psk, chacha: chacha}}
}

func (o *old) read() ([]byte, error) {
	if err := o.reader(); err != nil {
		return nil, err
	}
	h, err := o.piece(2, nil)
	if err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(h)) & maxRecord
	if size == 0 {
		return nil, errEnd
	}
	return o.piece(size, nil)
}

func (o *old) write(p []byte, whole bool) error {
	if whole && len(p) > maxRecord {
		return errors.New("snell: the record is too long")
	}
	if err := o.writer(); err != nil {
		return err
	}
	out := o.takeSalt()
	if len(p) == 0 {
		out = o.w.seal(out, []byte{0, 0}, nil)
	}
	for len(p) > 0 {
		n := min(len(p), maxRecord)
		out = o.w.seal(out, binary.BigEndian.AppendUint16(nil, uint16(n)), nil)
		out = o.w.seal(out, p[:n], nil)
		p = p[n:]
	}
	_, err := o.c.Write(out)
	return err
}

// ---------- versions 4 and 5: records grow, the first one is padded ----------

const (
	headSize = 7 // version, two zeros, size of the padding, size of the data
	frame    = 1460
)

func head(padding, size int) []byte {
	b := binary.BigEndian.AppendUint16([]byte{4, 0, 0}, uint16(padding))
	return binary.BigEndian.AppendUint16(b, uint16(size))
}

var errHead = errors.New("snell: bad record: is the version of the server the same?")

type v4 struct {
	sealed
	padding int
	limit   int
	last    time.Time
}

func newV4(c net.Conn, psk []byte) framer {
	return &v4{sealed: sealed{c: c, psk: psk}, padding: 256 + mrand.IntN(256)}
}

func (v *v4) read() ([]byte, error) {
	if err := v.reader(); err != nil {
		return nil, err
	}
	h, err := v.piece(headSize, nil)
	if err != nil {
		return nil, err
	}
	if h[0] != 4 {
		return nil, errHead
	}
	padding, size := int(binary.BigEndian.Uint16(h[3:])), int(binary.BigEndian.Uint16(h[5:]))
	if size == 0 {
		if padding != 0 {
			return nil, errHead
		}
		return nil, errEnd
	}
	if size > maxRecord || padding > maxRecord {
		return nil, errHead
	}
	b := make([]byte, padding+size+tagSize)
	if _, err := io.ReadFull(v.c, b); err != nil {
		return nil, err
	}
	swap(b[:padding], b[padding:])
	return v.r.open(b[padding:], nil)
}

// swap exchanges every second byte of the padding with the data.
func swap(padding, data []byte) {
	for i := 0; i < min(len(padding), len(data)); i += 2 {
		padding[i], data[i] = data[i], padding[i]
	}
}

// most is how much the next record takes: little at first and after a pause, as a web server does.
func (v *v4) most() int {
	now := time.Now()
	n := v.limit
	switch {
	case v.last.IsZero():
		n = frame - 55 - v.padding
	case now.Sub(v.last) > 30*time.Second:
		n = frame - 39
	}
	v.last = now
	v.limit = min(n+frame-39, maxRecord)
	return n
}

func (v *v4) record(out, p []byte) []byte {
	padding := 0
	if out != nil && len(p) > 0 { // with the salt
		padding = v.padding
	}
	out = v.w.seal(out, head(padding, len(p)), nil)
	if len(p) == 0 {
		return out
	}
	data := v.w.seal(nil, p, nil)
	if padding > 0 {
		fill := paddingFor(data, padding)
		swap(fill, data)
		out = append(out, fill...)
	}
	return append(out, data...)
}

func (v *v4) write(p []byte, whole bool) error {
	if whole && len(p) > maxRecord {
		return errors.New("snell: the record is too long")
	}
	if err := v.writer(); err != nil {
		return err
	}
	if whole || len(p) == 0 {
		_, err := v.c.Write(v.record(v.takeSalt(), p))
		return err
	}
	var out []byte
	for len(p) > 0 {
		n := min(len(p), v.most())
		if salt := v.takeSalt(); salt != nil {
			out = v.record(salt, p[:n])
		} else {
			out = append(out, v.record(nil, p[:n])...)
		}
		p = p[n:]
	}
	_, err := v.c.Write(out)
	return err
}

// paddingFor makes the share of ones in the first packet unlike that of random data: that is what boxes on the way look for.
func paddingFor(data []byte, size int) []byte {
	b := make([]byte, size)
	ones := 0
	for _, x := range data[:len(data)&^3] {
		ones += bits.OnesCount8(x)
	}
	zeros := 8*len(data) - ones
	want := -1
	if ratio := float64(ones) / float64(max(zeros, 1)); ratio > 0.5 && ratio < 1.6 {
		target := 1.6
		if zeros < ones {
			target = 0.4
		}
		target += mrand.Float64() / 10
		want = int(float64(8*(size+len(data)))*(target/(target+1)) - float64(ones))
	}
	if want < 0 || want > 8*size {
		_, _ = rand.Read(b)
		return b
	}
	for i, place := range mrand.Perm(8 * size) {
		if i == want {
			break
		}
		b[place/8] |= 1 << (place % 8)
	}
	return b
}

// ---------- version 6 ----------

// names in profile.go
const (
	v6SaltSize         = saltSize
	v6TagSize          = tagSize
	v6HeaderCipherSize = headSize + tagSize
)

// v6 is version 4 in a disguise that depends on the key: the salt is spread over a block, a part that means nothing goes
// before every record, sizes follow a plan. Without a profile (mode unshaped) it is plain; raw is not even encrypted.
type v6 struct {
	sealed
	profile   *v6Profile
	raw       bool
	seqR, seq uint32
	chunk     int
	last      int64
}

func newV6(c net.Conn, psk []byte, profile *v6Profile, raw bool) framer {
	return &v6{sealed: sealed{c: c, psk: psk}, profile: profile, raw: raw}
}

func (v *v6) read() ([]byte, error) {
	h := make([]byte, headSize)
	var err error
	switch {
	case v.raw:
		_, err = io.ReadFull(v.c, h)
	case v.profile == nil:
		if err = v.reader(); err == nil {
			h, err = v.piece(headSize, nil)
		}
	default:
		if v.r == nil {
			block := make([]byte, v.profile.saltBlockLen)
			if _, err = io.ReadFull(v.c, block); err != nil {
				return nil, err
			}
			salt := v.profile.extractSalt(block)
			if v.r, err = newBox(v.psk, salt[:], false); err != nil {
				return nil, err
			}
		}
		prefix := make([]byte, v.profile.recordPrefixLen(v.seqR))
		if _, err = io.ReadFull(v.c, prefix); err == nil {
			h, err = v.piece(headSize, prefix)
		}
	}
	if err != nil {
		return nil, err
	}
	if h[0] != 4 {
		return nil, errHead
	}
	seq := v.seqR
	v.seqR++
	padding, size := int(binary.BigEndian.Uint16(h[3:])), int(binary.BigEndian.Uint16(h[5:]))
	if padding > 0 && v.profile == nil {
		return nil, errHead
	}
	tail := tagSize
	if size == 0 || v.raw {
		tail = 0
	}
	b := make([]byte, padding+size+tail)
	if _, err = io.ReadFull(v.c, b); err != nil {
		return nil, err
	}
	if size == 0 {
		return nil, errEnd
	}
	if v.raw {
		return b, nil
	}
	if v.profile != nil {
		v.profile.mixPaddingPayload(seq, b[:padding], b[padding:])
	}
	return v.r.open(b[padding:], b[:padding])
}

func (v *v6) most() int {
	if v.profile == nil {
		return 0xffff
	}
	now := time.Now().Unix()
	if v.last == 0 || now-v.last > int64(v.profile.idleResetSec) || v.chunk == 0 {
		v.chunk = v.profile.chunkInitial
	}
	n := v.profile.chunkPayloadLimit(v.seq, v.chunk)
	if v.seq == 0 {
		n = min(n, v.profile.firstRecordCap)
	}
	v.chunk, v.last = v.profile.nextChunkSize(v.chunk), now
	return max(1, min(n, 0xffff))
}

func (v *v6) record(out, p []byte) []byte {
	if v.raw {
		return append(append(out, head(0, len(p))...), p...)
	}
	salt := v.takeSalt()
	if v.profile == nil {
		out = v.w.seal(append(out, salt...), head(0, len(p)), nil)
		if len(p) > 0 {
			out = v.w.seal(out, p, nil)
		}
		return out
	}
	prefix := make([]byte, v.profile.recordPrefixLen(v.seq))
	var block []byte
	if salt != nil {
		block = make([]byte, v.profile.saltBlockLen)
		v.profile.fillPadding(0xffffffff, block)
		v.profile.writeSaltBlock(salt, block)
	}
	padding := make([]byte, v.profile.paddingLen(v.seq, len(p), len(prefix), max(0, len(block)-saltSize), len(block)))
	v.profile.fillPadding(v.seq, prefix)
	v.profile.fillPadding(v.seq, padding)
	out = append(append(out, block...), prefix...)
	out = v.w.seal(out, head(len(padding), len(p)), prefix)
	if len(p) > 0 {
		data := v.w.seal(nil, p, padding)
		v.profile.mixPaddingPayload(v.seq, padding, data)
		out = append(append(out, padding...), data...)
	} else {
		out = append(out, padding...)
	}
	v.seq++
	return out
}

func (v *v6) write(p []byte, whole bool) error {
	if whole && len(p) > 0xffff {
		return errors.New("snell: the record is too long")
	}
	if !v.raw {
		if err := v.writer(); err != nil {
			return err
		}
	}
	var out []byte
	for {
		n := min(len(p), v.most())
		if whole {
			n = len(p)
		}
		out = v.record(out, p[:n])
		if p = p[n:]; len(p) == 0 {
			break
		}
	}
	_, err := v.c.Write(out)
	return err
}
