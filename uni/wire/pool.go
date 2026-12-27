package wire

import (
	"math/bits"
	"sync"
)

// Buffers of powers of two, up to 128 KB. What is longer is not kept.
var pools [18]sync.Pool

// Buffer returns n bytes with anything in them.
func Buffer(n int) []byte {
	c := bits.Len(uint(max(n, 1) - 1))
	if c >= len(pools) {
		return make([]byte, n)
	}
	if b, ok := pools[c].Get().(*[]byte); ok {
		return (*b)[:n]
	}
	return make([]byte, n, 1<<c)
}

// Release takes a buffer back; nobody may use it after that.
func Release(b []byte) {
	if c := bits.Len(uint(max(cap(b), 1) - 1)); c < len(pools) && cap(b) == 1<<c {
		b = b[:0]
		pools[c].Put(&b)
	}
}
