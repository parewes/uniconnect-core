package vless

import (
	"bytes"
	"testing"
)

func record(typ byte, size int) []byte {
	return append([]byte{typ, 3, 3, byte(size >> 8), byte(size)}, bytes.Repeat([]byte{0xaa}, size)...)
}

func TestRecordEnd(t *testing.T) {
	data, hello := record(0x17, 100), record(0x16, 50)
	two := append(bytes.Clone(data), data...)
	for _, c := range []struct {
		name      string
		b         []byte
		skip      int
		typ       byte
		end, left int
	}{
		{"one record", data, 0, 0, 105, 0},
		{"two records", two, 0, 0, 210, 0},
		{"the second is cut", two[:150], 0, 0, 105, 60},
		{"a tail of an earlier record", two[45:], 60, 0x17, 165, 0},
		{"handshake", append(bytes.Clone(hello), data...), 0, 0, 0, 0},
		{"not TLS", []byte("GET / HTTP/1.1\r\n"), 0, 0, 0, -1},
		{"cut inside a header", append(bytes.Clone(data), 0x17, 3), 0, 0, 105, -1},
	} {
		if end, left, _ := recordEnd(c.b, c.skip, c.typ); end != c.end || left != c.left {
			t.Errorf("%s: end %d left %d, want %d and %d", c.name, end, left, c.end, c.left)
		}
	}
}

// Whatever the pieces are in which the padded blocks arrive, the content must come out whole, and the bytes after the
// last block must not be taken for a block.
func TestUnpad(t *testing.T) {
	id := [16]byte{1, 2, 3}
	parts := [][]byte{[]byte("hello"), bytes.Repeat([]byte("x"), 3000), []byte("last")}
	for _, end := range []byte{padEnd, padDirect} {
		w := &visionConn{id: id}
		var wire []byte
		for i, p := range parts {
			command := byte(padContinue)
			if i == len(parts)-1 {
				command = end
			}
			wire = w.block(wire, p, command, i == 0)
		}
		wire = append(wire, "after"...)
		want := append(bytes.Join(parts, nil), "after"...)
		for _, size := range []int{21, 22, 100, 1500, len(wire)} {
			r := &visionConn{id: id, padded: true}
			var got []byte
			for rest := bytes.Clone(wire); len(rest) > 0; {
				n := min(size, len(rest))
				if r.padded {
					got = append(got, r.unpad(rest[:n])...)
				} else {
					got = append(got, rest[:n]...)
				}
				rest = rest[n:]
			}
			if !bytes.Equal(got, want) {
				t.Errorf("command %d, pieces of %d: got %d bytes, want %d", end, size, len(got), len(want))
			}
			if r.padded || r.rawReads != (end == padDirect) {
				t.Errorf("command %d: padded %v, raw %v", end, r.padded, r.rawReads)
			}
		}
	}
}
