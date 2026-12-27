package hysteria2

// Obfuscation of the QUIC packets: Salamander and Gecko, both by the authors of Hysteria. Gecko also cuts the packets of
// the handshake into pieces of random size. The formats follow sing-quic (GPL-3.0).

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/blake2b"

	"github.com/parewes/uniconnect-core/v2/uni"
)

const (
	saltSize = 8

	geckoFlag      = 0x80 // the first bit of a QUIC packet with a long header: the handshake
	geckoHeader    = 5
	geckoMinPieces = 2
	geckoMaxPieces = 8
	geckoMaxSize   = 2048
	geckoTTL       = 8 * time.Second
	geckoWaiting   = 8
)

var scratch = sync.Pool{New: func() any { b := make([]byte, 0, geckoMaxSize+saltSize); return &b }}

type salamander struct {
	uni.PacketConn
	password []byte
}

func newSalamander(pc uni.PacketConn, password string) uni.PacketConn {
	return &salamander{PacketConn: pc, password: slices.Clip([]byte(password))}
}

func (s *salamander) mask(dst, src, salt []byte) {
	key := blake2b.Sum256(append(s.password, salt...))
	for len(src) > 0 {
		n := subtle.XORBytes(dst, src, key[:])
		dst, src = dst[n:], src[n:]
	}
}

func (s *salamander) WriteTo(p []byte, to uni.Target) (int, error) {
	pooled := scratch.Get().(*[]byte)
	defer scratch.Put(pooled)
	b := slices.Grow((*pooled)[:0], saltSize+len(p))[:saltSize+len(p)]
	*pooled = b
	_, _ = rand.Read(b[:saltSize])
	s.mask(b[saltSize:], p, b[:saltSize])
	if _, err := s.PacketConn.WriteTo(b, to); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *salamander) ReadFrom(p []byte) (int, uni.Target, error) {
	for {
		n, from, err := s.PacketConn.ReadFrom(p)
		if err != nil {
			return 0, from, err
		}
		if n <= saltSize {
			continue
		}
		var salt [saltSize]byte
		copy(salt[:], p)
		data := p[:copy(p, p[saltSize:n])] // moved first: XORBytes does not take slices that overlap
		s.mask(data, data, salt[:])
		return len(data), from, nil
	}
}

type gecko struct {
	uni.PacketConn // Salamander
	min, max       int
	number         atomic.Uint32
	waiting        map[byte]*geckoPacket // used by the reader only
}

type geckoPacket struct {
	pieces [][]byte
	left   int
	until  time.Time
}

func newGecko(pc uni.PacketConn, password string, minSize, maxSize int) (uni.PacketConn, error) {
	if minSize == 0 {
		minSize = 512
	}
	if maxSize == 0 {
		maxSize = 1200
	}
	if minSize < 0 || minSize > maxSize || maxSize > geckoMaxSize {
		return nil, fmt.Errorf("gecko: packet sizes must be within 1-%d", geckoMaxSize)
	}
	return &gecko{PacketConn: newSalamander(pc, password), min: minSize, max: maxSize, waiting: map[byte]*geckoPacket{}}, nil
}

func (g *gecko) WriteTo(p []byte, to uni.Target) (int, error) {
	if len(p) == 0 || p[0]&geckoFlag == 0 {
		return g.PacketConn.WriteTo(p, to)
	}
	total := geckoMinPieces + mrand.IntN(geckoMaxPieces-geckoMinPieces+1)
	size, number := len(p)/total, byte(g.number.Add(1))
	for i := 0; i < total; i++ {
		piece := p[i*size:]
		if i < total-1 {
			piece = piece[:size]
		}
		padding := 0
		base := saltSize + geckoHeader + len(piece)
		if low := max(g.min, base); low <= g.max {
			padding = low - base + mrand.IntN(g.max-low+1)
		}
		b := make([]byte, geckoHeader+padding, geckoHeader+padding+len(piece))
		b[0], b[1], b[2] = geckoFlag, number, byte(i<<4|total)
		binary.BigEndian.PutUint16(b[3:], uint16(padding))
		_, _ = rand.Read(b[geckoHeader:])
		if _, err := g.PacketConn.WriteTo(append(b, piece...), to); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (g *gecko) ReadFrom(p []byte) (int, uni.Target, error) {
	for {
		n, from, err := g.PacketConn.ReadFrom(p)
		if err != nil || p[0]&geckoFlag == 0 {
			return n, from, err
		}
		if n < geckoHeader {
			continue
		}
		index, total := int(p[2]>>4), int(p[2]&15)
		start := geckoHeader + int(binary.BigEndian.Uint16(p[3:]))
		if total < geckoMinPieces || total > geckoMaxPieces || index >= total || start > n {
			continue
		}
		if whole := g.join(p[1], index, total, p[start:n]); whole != nil && len(whole) <= len(p) {
			return copy(p, whole), from, nil
		}
	}
}

func (g *gecko) join(number byte, index, total int, piece []byte) []byte {
	now := time.Now()
	for k, w := range g.waiting {
		if now.After(w.until) {
			delete(g.waiting, k)
		}
	}
	w := g.waiting[number]
	if w == nil {
		if len(g.waiting) >= geckoWaiting {
			return nil
		}
		w = &geckoPacket{pieces: make([][]byte, total), left: total, until: now.Add(geckoTTL)}
		g.waiting[number] = w
	}
	if len(w.pieces) != total || w.pieces[index] != nil {
		return nil
	}
	w.pieces[index] = append(make([]byte, 0, len(piece)), piece...)
	if w.left--; w.left > 0 {
		return nil
	}
	delete(g.waiting, number)
	return slices.Concat(w.pieces...)
}

func (c *Config) obfuscate(pc uni.PacketConn) (uni.PacketConn, error) {
	switch c.Obfs {
	case "":
		return pc, nil
	case "salamander":
		return newSalamander(pc, c.ObfsPassword), nil
	case "gecko":
		return newGecko(pc, c.ObfsPassword, c.GeckoMin, c.GeckoMax)
	}
	return nil, errors.New("unknown obfuscation " + c.Obfs)
}
