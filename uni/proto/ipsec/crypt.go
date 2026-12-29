// Package ipsec is an IPsec client that needs neither the kernel nor any rights: IKEv2 (RFC 7296) with a shared key, with a
// name and a password (EAP-MSCHAPv2) or with a certificate, and L2TP inside of IPsec (RFC 3193) with IKEv1, as old servers have
// it. Packets always go in UDP (RFC 3948), so they get through NAT and through another server.
//
// All ciphers, digests and curves are those of the library of Go. Weak ones are not offered: no DES, no MD5, no 1024-bit groups.
// The exceptions are inside of MSCHAPv2, which is made of MD4 and DES: it is only used under IPsec and never alone.
package ipsec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"sync/atomic"

	"github.com/parewes/uniconnect-core/v2/uni/ipnet"
)

// ---------- groups for the exchange of keys ----------

const (
	groupMODP2048 = 14
	groupP256     = 19
	groupP384     = 20
	groupX25519   = 31
)

// modp2048 is the prime of group 14 (RFC 3526, 3).
var modp2048, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
	"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
	"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"+
	"83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"+
	"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"+
	"15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)

// exchange is our half of a shared secret.
type exchange struct {
	group  uint16
	public []byte
	finish func(theirs []byte) ([]byte, error)
}

func newExchange(group uint16) (*exchange, error) {
	curves := map[uint16]ecdh.Curve{groupX25519: ecdh.X25519(), groupP256: ecdh.P256(), groupP384: ecdh.P384()}
	if c := curves[group]; c != nil {
		k, err := c.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		prefix := []byte{4} // IKE sends the point without the byte that says it is not compressed
		if group == groupX25519 {
			prefix = nil
		}
		return &exchange{group, k.PublicKey().Bytes()[len(prefix):], func(theirs []byte) ([]byte, error) {
			p, err := c.NewPublicKey(append(bytes.Clone(prefix), theirs...))
			if err != nil {
				return nil, err
			}
			return k.ECDH(p)
		}}, nil
	}
	if group != groupMODP2048 {
		return nil, fmt.Errorf("the server wants the group %d, it is not known", group)
	}
	const size = 256
	secret := make([]byte, 40) // twice the strength of the group is enough
	_, _ = rand.Read(secret)
	x := new(big.Int).SetBytes(secret)
	return &exchange{group, new(big.Int).Exp(big.NewInt(2), x, modp2048).FillBytes(make([]byte, size)), func(theirs []byte) ([]byte, error) {
		y, one := new(big.Int).SetBytes(theirs), big.NewInt(1)
		if y.Cmp(one) <= 0 || y.Cmp(new(big.Int).Sub(modp2048, one)) >= 0 {
			return nil, errors.New("the key of the server is not valid")
		}
		return new(big.Int).Exp(y, x, modp2048).FillBytes(make([]byte, size)), nil
	}}, nil
}

// ---------- digests ----------

type digest struct {
	new func() hash.Hash
	key int // of the PRF and of the integrity check
	icv int // how much of it is sent
}

var (
	sha1_96    = digest{sha1.New, 20, 12}
	sha256_128 = digest{sha256.New, 32, 16}
	sha384_192 = digest{sha512.New384, 48, 24}
	sha512_256 = digest{sha512.New, 64, 32}
)

func (d digest) mac(key []byte, parts ...[]byte) []byte {
	m := hmac.New(d.new, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

func (d digest) sum(parts ...[]byte) []byte {
	h := d.new()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// ---------- packets of ESP ----------

// suite is how packets are protected: an AEAD, or CBC with a check.
type suite struct {
	gcm   bool
	key   int // without the salt
	check digest
}

const saltSize = 4

func (s suite) size() int {
	if s.gcm {
		return s.key + saltSize
	}
	return s.key + s.check.key
}

// sealer protects what one side sends. The same is used for the messages of IKEv2.
type sealer struct {
	suite
	aead  cipher.AEAD
	salt  []byte
	block cipher.Block
	mac   []byte
}

// newSealer takes the key of the cipher (with the salt) and the key of the check.
func (s suite) newSealer(key, mac []byte) (*sealer, error) {
	b, err := aes.NewCipher(key[:s.key])
	if err != nil {
		return nil, err
	}
	x := &sealer{suite: s, block: b, mac: mac}
	if s.gcm {
		x.salt = key[s.key : s.key+saltSize]
		x.aead, err = cipher.NewGCM(b)
	}
	return x, err
}

func (x *sealer) ivSize() int {
	if x.gcm {
		return 8
	}
	return aes.BlockSize
}

func (x *sealer) icvSize() int {
	if x.gcm {
		return 16
	}
	return x.check.icv
}

// alignment of what is encrypted
func (x *sealer) align() int {
	if x.gcm {
		return 4
	}
	return aes.BlockSize
}

// seal puts the encrypted text after head, with the IV in front and the check behind; the check covers head too.
func (x *sealer) seal(head, plain []byte) []byte {
	iv := make([]byte, x.ivSize())
	_, _ = rand.Read(iv)
	out := make([]byte, 0, len(head)+len(iv)+len(plain)+x.icvSize())
	out = append(append(out, head...), iv...)
	if x.gcm {
		return x.aead.Seal(out, append(bytes.Clone(x.salt), iv...), plain, head)
	}
	at := len(out)
	out = append(out, plain...)
	cipher.NewCBCEncrypter(x.block, iv).CryptBlocks(out[at:], out[at:])
	return append(out, x.check.mac(x.mac, out)[:x.check.icv]...)
}

// open gives the text back; it is written over the packet.
func (x *sealer) open(head int, p []byte) ([]byte, bool) {
	iv, icv := x.ivSize(), x.icvSize()
	if len(p) < head+iv+icv {
		return nil, false
	}
	nonce, body := p[head:head+iv], p[head+iv:]
	if x.gcm {
		out, err := x.aead.Open(body[:0], append(bytes.Clone(x.salt), nonce...), body, p[:head])
		return out, err == nil
	}
	end := len(p) - icv
	body = p[head+iv : end]
	if len(body) == 0 || len(body)%aes.BlockSize != 0 || !hmac.Equal(p[end:], x.check.mac(x.mac, p[:end])[:icv]) {
		return nil, false
	}
	cipher.NewCBCDecrypter(x.block, nonce).CryptBlocks(body, body)
	return body, true
}

// child is a pair of ways for packets: "child" is the word of IKEv2.
type child struct {
	out, in       *sealer
	spiOut, spiIn uint32
	seq           atomic.Uint32
	came          ipnet.Window
}

var errSpent = errors.New("ipsec: the key has been used for too many packets")

const (
	nextIPv4 = 4
	nextUDP  = 17
	nextIPv6 = 41
)

func (c *child) seal(next byte, p []byte) ([]byte, error) {
	n := c.seq.Add(1)
	if n > 0xfff00000 {
		return nil, errSpent
	}
	head := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(make([]byte, 0, 8), c.spiOut), n)
	align := c.out.align()
	pad := (align - (len(p)+2)%align) % align
	plain := make([]byte, 0, len(p)+pad+2)
	plain = append(plain, p...)
	for i := range pad {
		plain = append(plain, byte(i+1))
	}
	return c.out.seal(head, append(plain, byte(pad), next)), nil
}

func (c *child) open(p []byte) (next byte, body []byte, ok bool) {
	if len(p) < 8 {
		return
	}
	n := binary.BigEndian.Uint32(p[4:])
	plain, ok := c.in.open(8, p)
	if !ok || len(plain) < 2 || !c.came.Take(uint64(n)) {
		return 0, nil, false
	}
	pad, next := int(plain[len(plain)-2]), plain[len(plain)-1]
	if len(plain) < pad+2 {
		return 0, nil, false
	}
	return next, plain[:len(plain)-2-pad], true
}

// newChild cuts the keys: first those of the side that has begun the exchange.
func newChild(s suite, material []byte, weBegan bool, spiOut, spiIn uint32) (*child, error) {
	cut := func(at int) (*sealer, error) {
		b := material[at*s.size():]
		n := s.key
		if s.gcm {
			n += saltSize
			return s.newSealer(b[:n], nil)
		}
		return s.newSealer(b[:n], b[n:n+s.check.key])
	}
	first, err := cut(0)
	if err != nil {
		return nil, err
	}
	second, err := cut(1)
	if err != nil {
		return nil, err
	}
	if !weBegan {
		first, second = second, first
	}
	return &child{out: first, in: second, spiOut: spiOut, spiIn: spiIn}, nil
}

func newSPI() uint32 {
	var b [4]byte
	for {
		_, _ = rand.Read(b[:])
		if n := binary.BigEndian.Uint32(b[:]); n > 0xff { // the first ones have a meaning of their own
			return n
		}
	}
}
