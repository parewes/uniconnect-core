package stream

// What makes packets of mKCP look like something else, after transport/internet/finalmask/mkcp of Xray-core (MPL-2.0).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	mrand "math/rand/v2"
	"strings"

	"github.com/miekg/dns"
)

// KCPMask is a header in front of a packet or, without one, a cipher over it: AES with the password, or a checksum with a
// simple XOR if there is none.
type KCPMask struct {
	Header string `json:"header,omitempty"` // dns, dtls, srtp, utp, wechat, wireguard
	Value  string `json:"value,omitempty"`  // dns: the name asked for; without a header: the password
}

type kcpMask interface {
	seal(p []byte) []byte
	open(p []byte) []byte // in place; nil: not ours
}

func kcpMasks(list []KCPMask) ([]kcpMask, error) {
	out := make([]kcpMask, 0, len(list))
	for _, m := range list {
		x, err := m.mask()
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, nil
}

func (m KCPMask) mask() (kcpMask, error) {
	switch h := strings.ToLower(m.Header); h {
	case "":
		if m.Value == "" {
			return kcpSimple{}, nil
		}
		key := sha256.Sum256([]byte(m.Value))
		b, err := aes.NewCipher(key[:16])
		if err != nil {
			return nil, err
		}
		a, err := cipher.NewGCM(b)
		return kcpSealed{a}, err
	case "dns":
		q := &dns.Msg{MsgHdr: dns.MsgHdr{RecursionDesired: true}}
		name := m.Value
		if name == "" {
			name = "www.baidu.com"
		}
		q.SetQuestion(dns.Fqdn(name), dns.TypeA)
		b, err := q.Pack()
		if err != nil {
			return nil, fmt.Errorf("mkcp: %q is not a name", name)
		}
		return &kcpPrefix{size: len(b), fill: func(p []byte) {
			copy(p, b)
			binary.BigEndian.PutUint16(p, uint16(mrand.Uint32()))
		}}, nil
	case "dtls":
		var number uint32
		length := uint16(0)
		return &kcpPrefix{size: 13, fill: func(p []byte) {
			p[0], p[1], p[2] = 23, 254, 253 // data of DTLS 1.2
			binary.BigEndian.PutUint32(p[7:], number)
			binary.BigEndian.PutUint16(p[11:], length)
			number++
			if length += 17; length > 100 {
				length -= 50
			}
		}}, nil
	case "srtp":
		var number uint16
		return &kcpPrefix{size: 4, fill: func(p []byte) { number++; binary.BigEndian.PutUint16(p[2:], number) }}, nil
	case "utp":
		return &kcpPrefix{size: 4, fill: func([]byte) {}}, nil
	case "wechat":
		var number uint32
		return &kcpPrefix{size: 13, fill: func(p []byte) {
			number++
			copy(p, []byte{0xa1, 0x08, 0, 0, 0, 0, 0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30})
			binary.BigEndian.PutUint32(p[2:], number)
		}}, nil
	case "wireguard":
		return &kcpPrefix{size: 4, fill: func(p []byte) { p[0] = 4 }}, nil
	default:
		return nil, fmt.Errorf("mkcp: unknown header %q", m.Header)
	}
}

// kcpPrefix belongs to one connection and is used under its lock.
type kcpPrefix struct {
	size int
	fill func(p []byte) // gets zeros
}

func (m *kcpPrefix) seal(p []byte) []byte {
	out := make([]byte, m.size, m.size+len(p))
	m.fill(out)
	return append(out, p...)
}

func (m *kcpPrefix) open(p []byte) []byte {
	if len(p) < m.size {
		return nil
	}
	return p[m.size:]
}

type kcpSealed struct{ cipher.AEAD }

func (m kcpSealed) seal(p []byte) []byte {
	n := m.NonceSize()
	out := make([]byte, n, n+len(p)+m.Overhead())
	_, _ = rand.Read(out)
	return m.Seal(out, out[:n], p, nil)
}

func (m kcpSealed) open(p []byte) []byte {
	n := m.NonceSize()
	if len(p) < n {
		return nil
	}
	out, err := m.Open(p[n:n], p[:n], p[n:], nil)
	if err != nil {
		return nil
	}
	return out
}

// kcpSimple is a checksum and a length, with every word mixed into the next.
type kcpSimple struct{}

func (kcpSimple) seal(p []byte) []byte {
	out := make([]byte, 6, 6+len(p))
	binary.BigEndian.PutUint16(out[4:], uint16(len(p)))
	out = append(out, p...)
	h := fnv.New32a()
	_, _ = h.Write(out[4:])
	binary.BigEndian.PutUint32(out, h.Sum32())
	for i := 4; i < len(out); i++ {
		out[i] ^= out[i-4]
	}
	return out
}

func (kcpSimple) open(p []byte) []byte {
	if len(p) < 6 {
		return nil
	}
	for i := len(p) - 1; i >= 4; i-- {
		p[i] ^= p[i-4]
	}
	h := fnv.New32a()
	_, _ = h.Write(p[4:])
	if binary.BigEndian.Uint32(p) != h.Sum32() || int(binary.BigEndian.Uint16(p[4:])) != len(p)-6 {
		return nil
	}
	return p[6:]
}
