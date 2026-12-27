package sudoku

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"filippo.io/edwards25519"
)

// A client has the private key, whole or in two parts, its server the public one. Many keys: half of the private ones can
// be read as public ones.
func TestKeys(t *testing.T) {
	scalar := func() *edwards25519.Scalar {
		var b [64]byte
		_, _ = rand.Read(b[:])
		s, err := edwards25519.NewScalar().SetUniformBytes(b[:])
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for i := 0; i < 64; i++ {
		x, r := scalar(), scalar()
		public := hex.EncodeToString(new(edwards25519.Point).ScalarBaseMult(x).Bytes())
		if got := seedOf(hex.EncodeToString(x.Bytes())); got != public {
			t.Fatalf("the whole key: %s, expected %s", got, public)
		}
		k := edwards25519.NewScalar().Subtract(x, r)
		if got := seedOf(hex.EncodeToString(r.Bytes()) + hex.EncodeToString(k.Bytes())); got != public {
			t.Fatalf("the key in two parts: %s, expected %s", got, public)
		}
	}
	for _, key := range []string{"a word", "0123", strings.Repeat("ff", 32)} {
		if got := seedOf(key); got != key {
			t.Errorf("%s has become %s", key, got)
		}
	}
}
