package openvpn

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/parewes/uniconnect-core/v2/uni/ipnet"
)

// ---------- static keys ----------

// key2 is what OpenVPN calls two keys, one for each direction: 64 bytes for the cipher and 64 for the HMAC of both.
type key2 [256]byte

func (k *key2) cipher(i int) []byte { return k[i*128 : i*128+64] }
func (k *key2) hmac(i int) []byte   { return k[i*128+64 : i*128+128] }

func staticKey(text string) (*key2, error) {
	const begin, end = "-----BEGIN OpenVPN Static key V1-----", "-----END OpenVPN Static key V1-----"
	_, rest, ok := strings.Cut(text, begin)
	body, _, ok2 := strings.Cut(rest, end)
	if !ok || !ok2 {
		return nil, errors.New("this is not a static key of OpenVPN")
	}
	b, err := hex.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil || len(b) != 256 {
		return nil, errors.New("a static key of OpenVPN is 256 bytes in hex")
	}
	return (*key2)(b), nil
}

// ---------- the control channel ----------

// wrapper protects the packets of the control channel. head is the code of the packet and the session it is of.
type wrapper interface {
	seal(head, body []byte) []byte
	open(p []byte) (body []byte, ok bool)
}

const headSize = 1 + 8

type plainWrap struct{}

func (plainWrap) seal(head, body []byte) []byte { return append(bytes.Clone(head), body...) }
func (plainWrap) open(p []byte) ([]byte, bool) {
	if len(p) < headSize {
		return nil, false
	}
	return p[headSize:], true
}

// numbered are the number and the time that stand in every protected packet.
type numbered struct {
	next atomic.Uint32
	came ipnet.Window
}

func (n *numbered) stamp() []byte {
	b := binary.BigEndian.AppendUint32(nil, n.next.Add(1))
	return binary.BigEndian.AppendUint32(b, uint32(time.Now().Unix()))
}

// authWrap is "tls-auth": an HMAC over everything.
type authWrap struct {
	numbered
	hash    func() hash.Hash
	out, in []byte
}

func (w *authWrap) sum(key, stamp, head, body []byte) []byte {
	m := hmac.New(w.hash, key)
	m.Write(stamp)
	m.Write(head)
	m.Write(body)
	return m.Sum(nil)
}

func (w *authWrap) seal(head, body []byte) []byte {
	stamp := w.stamp()
	out := append(bytes.Clone(head), w.sum(w.out, stamp, head, body)...)
	return append(append(out, stamp...), body...)
}

func (w *authWrap) open(p []byte) ([]byte, bool) {
	size := w.hash().Size()
	if len(p) < headSize+size+8 {
		return nil, false
	}
	head, sum, stamp, body := p[:headSize], p[headSize:headSize+size], p[headSize+size:headSize+size+8], p[headSize+size+8:]
	if !hmac.Equal(sum, w.sum(w.in, stamp, head, body)) || !w.came.Take(uint64(binary.BigEndian.Uint32(stamp))) {
		return nil, false
	}
	return body, true
}

// cryptWrap is "tls-crypt": the HMAC is also what the cipher begins with.
type cryptWrap struct {
	numbered
	outMAC, inMAC []byte
	outKey, inKey cipher.Block
}

func newCryptWrap(k *key2) *cryptWrap {
	w := &cryptWrap{outMAC: k.hmac(1)[:32], inMAC: k.hmac(0)[:32]} // the client has the second key
	w.outKey, _ = aes.NewCipher(k.cipher(1)[:32])
	w.inKey, _ = aes.NewCipher(k.cipher(0)[:32])
	return w
}

func (w *cryptWrap) seal(head, body []byte) []byte {
	out := append(bytes.Clone(head), w.stamp()...)
	m := hmac.New(sha256.New, w.outMAC)
	m.Write(out)
	m.Write(body)
	tag := m.Sum(nil)
	out = append(out, tag...)
	at := len(out)
	out = append(out, body...)
	cipher.NewCTR(w.outKey, tag[:16]).XORKeyStream(out[at:], out[at:])
	return out
}

func (w *cryptWrap) open(p []byte) ([]byte, bool) {
	const begin = headSize + 8 + 32
	if len(p) < begin {
		return nil, false
	}
	tag, body := p[headSize+8:begin], bytes.Clone(p[begin:])
	cipher.NewCTR(w.inKey, tag[:16]).XORKeyStream(body, body)
	m := hmac.New(sha256.New, w.inMAC)
	m.Write(p[:headSize+8])
	m.Write(body)
	if !hmac.Equal(tag, m.Sum(nil)) || !w.came.Take(uint64(binary.BigEndian.Uint32(p[headSize:]))) {
		return nil, false
	}
	return body, true
}

// cryptV2 reads the client key of "tls-crypt-v2": the key, and the same key wrapped for the server, which goes to it with the
// first packet.
func cryptV2(text string) (k *key2, wrapped []byte, err error) {
	b, _ := pem.Decode([]byte(text))
	var raw []byte
	if b != nil {
		raw = b.Bytes
	} else if raw, err = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), "")); err != nil {
		return nil, nil, errors.New("the key of tls-crypt-v2 cannot be read")
	}
	if len(raw) < 256+32+2 {
		return nil, nil, errors.New("the key of tls-crypt-v2 is too short")
	}
	return (*key2)(raw[:256]), raw[256:], nil
}

// ---------- the keys of the data ----------

// prf is that of TLS 1.0 (RFC 2246, 5): servers without the exporter of TLS make the keys with it.
func prf(secret []byte, label string, seeds ...[]byte) func(n int) []byte {
	seed := []byte(label)
	for _, s := range seeds {
		seed = append(seed, s...)
	}
	expand := func(h func() hash.Hash, secret []byte, n int) (out []byte) {
		sum := func(parts ...[]byte) []byte {
			m := hmac.New(h, secret)
			for _, p := range parts {
				m.Write(p)
			}
			return m.Sum(nil)
		}
		for a := sum(seed); len(out) < n; a = sum(a) {
			out = append(out, sum(a, seed)...)
		}
		return out[:n]
	}
	return func(n int) []byte {
		half := (len(secret) + 1) / 2
		out := expand(md5.New, secret[:half], n)
		subtle.XORBytes(out, out, expand(sha1.New, secret[len(secret)-half:], n))
		return out
	}
}

var digests = map[string]func() hash.Hash{"SHA1": sha1.New, "SHA224": sha256.New224, "SHA256": sha256.New, "SHA384": sha512.New384, "SHA512": sha512.New, "MD5": md5.New}

func digest(name string) (func() hash.Hash, error) {
	if name == "" {
		name = "SHA1"
	}
	if h := digests[strings.TrimPrefix(strings.ReplaceAll(strings.ToUpper(name), "-", ""), "RSA")]; h != nil {
		return h, nil
	}
	return nil, fmt.Errorf("the digest %q is not known", name)
}

// known are the ciphers of the data: how long the key is, and whether it is an AEAD.
var known = map[string]struct {
	key  int
	aead bool
}{
	"AES-128-GCM": {16, true}, "AES-192-GCM": {24, true}, "AES-256-GCM": {32, true}, "CHACHA20-POLY1305": {32, true},
	"AES-128-CBC": {16, false}, "AES-192-CBC": {24, false}, "AES-256-CBC": {32, false},
}

// dataKeys seal and open the packets of one key.
type dataKeys struct {
	id      byte
	aead    [2]cipher.AEAD // out, in
	iv      [2][8]byte
	block   [2]cipher.Block // of CBC
	mac     [2][]byte
	hash    func() hash.Hash
	next    atomic.Uint32
	came    ipnet.Window
	expires time.Time // zero: it is the newest one
}

var errSpent = errors.New("openvpn: the key has been used for too many packets")

func newDataKeys(id byte, name string, h func() hash.Hash, k *key2) (*dataKeys, error) {
	c, ok := known[name]
	if !ok {
		return nil, fmt.Errorf("the server wants the cipher %q, it is not known", name)
	}
	d := &dataKeys{id: id, hash: h}
	for i := range 2 { // the client sends with the first key
		key, mac := k.cipher(i)[:c.key], k.hmac(i)
		var err error
		switch {
		case name == "CHACHA20-POLY1305":
			d.aead[i], err = chacha20poly1305.New(key)
		default:
			var b cipher.Block
			if b, err = aes.NewCipher(key); err == nil && c.aead {
				d.aead[i], err = cipher.NewGCM(b)
			} else {
				d.block[i], d.mac[i] = b, bytes.Clone(mac[:h().Size()])
			}
		}
		if err != nil {
			return nil, err
		}
		copy(d.iv[i][:], mac)
	}
	return d, nil
}

const tagSize = 16

// seal puts the packet after head, which is not encrypted: the code of the packet and, in version 2, the number of the peer.
func (d *dataKeys) seal(head, p []byte) ([]byte, error) {
	n := d.next.Add(1)
	if n > 0xfff00000 {
		return nil, errSpent
	}
	number := binary.BigEndian.AppendUint32(nil, n)
	if a := d.aead[0]; a != nil {
		ad := number
		if len(head) == 4 {
			ad = append(bytes.Clone(head), number...)
		}
		out := make([]byte, len(head)+4+tagSize, len(head)+4+tagSize+len(p)+tagSize)
		copy(out, head)
		copy(out[len(head):], number)
		at := len(out)
		out = a.Seal(out, append(bytes.Clone(number), d.iv[0][:]...), p, ad)
		copy(out[len(head)+4:], out[len(out)-tagSize:]) // OpenVPN has the tag in front
		return out[:at+len(p)], nil
	}
	pad := aes.BlockSize - (4+len(p))%aes.BlockSize
	plain := append(append(number, p...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	iv := make([]byte, aes.BlockSize)
	_, _ = rand.Read(iv)
	cipher.NewCBCEncrypter(d.block[0], iv).CryptBlocks(plain, plain)
	m := hmac.New(d.hash, d.mac[0])
	m.Write(iv)
	m.Write(plain)
	return append(append(append(bytes.Clone(head), m.Sum(nil)...), iv...), plain...), nil
}

// open gives the packet back; the slice may be a part of p.
func (d *dataKeys) open(head int, p []byte) ([]byte, bool) {
	body := p[head:]
	if a := d.aead[1]; a != nil {
		if len(body) < 4+tagSize {
			return nil, false
		}
		number, tag := body[:4], bytes.Clone(body[4:4+tagSize])
		ad := number
		if head == 4 {
			ad = p[:8]
		}
		ad = bytes.Clone(ad)
		sealed := append(body[4+tagSize:], tag...) // the place is there: tag has been before it, but do not overwrite others
		out, err := a.Open(sealed[:0], append(bytes.Clone(number), d.iv[1][:]...), sealed, ad)
		if err != nil || !d.came.Take(uint64(binary.BigEndian.Uint32(ad[len(ad)-4:]))) {
			return nil, false
		}
		return out, true
	}
	size := d.hash().Size()
	if len(body) < size+2*aes.BlockSize || (len(body)-size)%aes.BlockSize != 0 {
		return nil, false
	}
	m := hmac.New(d.hash, d.mac[1])
	m.Write(body[size:])
	if !hmac.Equal(m.Sum(nil), body[:size]) {
		return nil, false
	}
	iv, plain := body[size:size+aes.BlockSize], body[size+aes.BlockSize:]
	cipher.NewCBCDecrypter(d.block[1], iv).CryptBlocks(plain, plain)
	pad := int(plain[len(plain)-1])
	if pad == 0 || pad > aes.BlockSize || pad+4 > len(plain) || !d.came.Take(uint64(binary.BigEndian.Uint32(plain))) {
		return nil, false
	}
	return plain[4 : len(plain)-pad], true
}
