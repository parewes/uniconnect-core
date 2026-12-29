package ss

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"testing"
	"time"
)

// trickle gives its bytes in pieces of any size, as a network does.
type trickle struct {
	net.Conn
	b    []byte
	most int
}

func (t *trickle) Read(p []byte) (int, error) {
	if len(t.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p[:min(len(p), 1+rand.IntN(t.most))], t.b)
	t.b = t.b[n:]
	return n, nil
}

type sink struct {
	net.Conn
	bytes.Buffer
}

func (s *sink) Write(p []byte) (int, error) { return s.Buffer.Write(p) }
func (s *sink) Read([]byte) (int, error)    { return 0, io.EOF }

func TestPieces(t *testing.T) {
	m := methods["aes-128-gcm"]
	key := bytes.Repeat([]byte{7}, m.key)
	box := func() *box {
		a, err := m.aead(key)
		if err != nil {
			t.Fatal(err)
		}
		return newBox(a)
	}
	for _, v22 := range []bool{false, true} {
		m.v22 = v22
		out := &sink{}
		w := &streamConn{Conn: out, s: &client{method: m}, w: box(), timer: time.NewTimer(time.Hour)}
		var want []byte
		for _, size := range []int{1, 0, 100, 2048, 5000, 16 << 10, 32 << 10, 200000, 3, 70000, 1} {
			p := make([]byte, size)
			for i := range p {
				p[i] = byte(rand.Uint32())
			}
			if n, err := w.Write(p); n != size || err != nil {
				t.Fatal(n, err)
			}
			want = append(want, p...)
		}
		all := bytes.Clone(out.Bytes())
		for _, most := range []int{1, 17, 1500, 1 << 20} {
			r := &streamConn{Conn: &trickle{b: bytes.Clone(all), most: most}, s: &client{method: m}, r: box()}
			got, err := io.ReadAll(r)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("2022: %v, by %d: %d of %d bytes, %v", v22, most, len(got), len(want), err)
			}
		}
		r := &streamConn{Conn: &trickle{b: bytes.Clone(all[:len(all)-5]), most: 1500}, s: &client{method: m}, r: box()}
		if _, err := io.ReadAll(r); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("a stream that has been cut off: %v", err)
		}
	}
}
