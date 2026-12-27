package ss

import "testing"

func TestWindow(t *testing.T) {
	var w window
	for _, c := range []struct {
		n    uint64
		want bool
	}{{5, true}, {5, false}, {3, true}, {3, false}, {70, true}, {5, false}, {7, true}, {6, false}, {1000, true}, {999, true}, {999, false}, {900, false}} {
		if got := w.accept(c.n); got != c.want {
			t.Errorf("%d: %v, want %v", c.n, got, c.want)
		}
	}
}

func TestPasswordKey(t *testing.T) {
	// EVP_BytesToKey(MD5, no salt) of "test"
	const want = "\x09\x8f\x6b\xcd\x46\x21\xd3\x73\xca\xde\x4e\x83\x26\x27\xb4\xf6"
	if got := string(passwordKey("test", 16)); got != want {
		t.Errorf("%x", got)
	}
}
