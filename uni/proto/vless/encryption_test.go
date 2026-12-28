package vless

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	mrand "math/rand/v2"
	"net"
	"strings"
	"testing"
)

func TestEncryptionText(t *testing.T) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
	for _, good := range []string{"native.0rtt." + key, "xorpub.1rtt." + key, "random.0rtt." + key + "." + key, "native.1rtt.100-111-1111.75-0-111.50-0-3333." + key} {
		if _, err := newEncryption("mlkem768x25519plus." + good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{"", "native.0rtt", "native.0rtt.100-111-1111", "other.0rtt." + key, "native.2rtt." + key, "native.0rtt." + key[:30], "native.0rtt.100-10-20." + key,
		"native.0rtt.50-111-1111." + key, "native.0rtt.100-111." + key, "native.0rtt." + key + ".100-111-1111", "native.0rtt.100-60000-65000.0-0-0.50-1-9000." + key} {
		if _, err := newEncryption("mlkem768x25519plus." + bad); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
	if _, err := newEncryption("aes." + strings.Repeat("x", 30)); err == nil {
		t.Error("an unknown name is accepted")
	}
}

// The headers of records are hidden and found again however the stream is cut.
func TestVeil(t *testing.T) {
	var stream []byte
	stream = append(stream, "not a record"...)
	for i := 0; i < 40; i++ {
		b := make([]byte, 5+17+mrand.IntN(600))
		_, _ = rand.Read(b)
		b[0], b[1], b[2], b[3], b[4] = 23, 3, 3, byte((len(b)-5)>>8), byte(len(b)-5)
		stream = append(stream, b...)
	}
	key, iv := []byte("key"), make([]byte, 16)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	out := &veil{Conn: a, out: keystream(key, iv), skipOut: 12}
	in := &veil{Conn: b, in: keystream(key, iv), skipIn: 12}
	go func() {
		for p := stream; len(p) > 0; {
			n := 1 + mrand.IntN(min(len(p), 90))
			if _, err := out.Write(p[:n]); err != nil {
				return
			}
			p = p[n:]
		}
		_ = a.Close()
	}()
	var got []byte
	p := make([]byte, 7)
	for {
		n, err := in.Read(p)
		got = append(got, p[:n]...)
		if err != nil {
			break
		}
	}
	if !bytes.Equal(got, stream) {
		t.Errorf("%d bytes of %d, or other ones", len(got), len(stream))
	}
}
