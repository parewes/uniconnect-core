package ipsec

import (
	"bytes"
	"crypto/des"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// MSCHAPv2 (RFC 2759), the way to say a name and a password that both EAP and PPP have here, and the keys that come out of
// it (RFC 3079).

type mschap struct {
	name, password string
	theirs, ours   [16]byte
	answer         []byte // the NT response
}

func md4of(b []byte) []byte {
	h := md4.New()
	h.Write(b)
	return h.Sum(nil)
}

func passwordHash(password string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(password)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return md4of(b)
}

// oddKey spreads 7 bytes over the 8 that DES wants.
func oddKey(k []byte) []byte {
	var v uint64
	for _, b := range k {
		v = v<<8 | uint64(b)
	}
	out := make([]byte, 8)
	for i := range out {
		out[i] = byte(v>>(49-7*i)) << 1
	}
	return out
}

// user is the name without the domain: "OFFICE\user".
func (m *mschap) user() []byte { return []byte(m.name[strings.LastIndexByte(m.name, '\\')+1:]) }

func (m *mschap) challenge() []byte {
	return sha1_96.sum(m.ours[:], m.theirs[:], m.user())[:8]
}

// respond makes the answer to a challenge: 16 bytes of our own, 8 of nothing, 24 of the answer, one of flags.
func (m *mschap) respond(challenge []byte) []byte {
	copy(m.theirs[:], challenge)
	if m.ours == [16]byte{} {
		_, _ = rand.Read(m.ours[:])
	}
	c := m.challenge()
	key := append(passwordHash(m.password), 0, 0, 0, 0, 0)
	m.answer = nil
	for i := range 3 {
		d, _ := des.NewCipher(oddKey(key[7*i : 7*i+7]))
		b := make([]byte, 8)
		d.Encrypt(b, c)
		m.answer = append(m.answer, b...)
	}
	return append(append(append(bytes.Clone(m.ours[:]), make([]byte, 8)...), m.answer...), 0)
}

var errStranger = errors.New("the server does not know the password itself")

// check makes sure that the server knows the password: message begins with "S=" and 40 digits.
func (m *mschap) check(message []byte) error {
	d := sha1_96.sum(md4of(passwordHash(m.password)), m.answer, []byte("Magic server to client signing constant"))
	d = sha1_96.sum(d, m.challenge(), []byte("Pad to make it do more than one iteration"))
	want := []byte("S=" + strings.ToUpper(hex.EncodeToString(d)))
	if len(message) < len(want) || !hmac.Equal(bytes.ToUpper(message[:len(want)]), want) {
		return errStranger
	}
	return nil
}

// key is the MSK of EAP: what the server receives with, what it sends with, and nothing.
func (m *mschap) key() []byte {
	master := sha1_96.sum(md4of(passwordHash(m.password)), m.answer, []byte("This is the MPPE Master Key"))[:16]
	side := func(magic string) []byte {
		return sha1_96.sum(master, make([]byte, 40), []byte(magic), bytes.Repeat([]byte{0xf2}, 40))[:16]
	}
	out := append(side("On the client side, this is the send key; on the server side, it is the receive key."),
		side("On the client side, this is the receive key; on the server side, it is the send key.")...)
	return append(out, make([]byte, 32)...)
}
