// Package unblock is the client-side "unblock server" layer: it reshapes the first packets of a TCP
// connection to a proxy server (split TCP segments, split the TLS record, cut the ClientHello inside
// the SNI, small delays) the way Zapret does, so a DPI box that only inspects the first packet may let
// the connection through. Nothing changes on the server: it reassembles the stream as usual.
// It works with any protocol on top of TCP (VLESS/REALITY, Trojan, VMess, AnyTLS, ShadowTLS, …).
package unblock

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Options is the "unblock" object of a server. Profile picks a preset; the other fields override it.
type Options struct {
	Profile  string `json:"profile,omitempty"`
	Split    string `json:"split,omitempty"`    // sni | labels | first | chunks | none
	Records  *bool  `json:"records,omitempty"`  // also split the TLS record into several records
	Segments *bool  `json:"segments,omitempty"` // send pieces as separate TCP segments (default true)
	Size     string `json:"size,omitempty"`     // chunk size range in bytes, "20-60"
	Until    string `json:"until,omitempty"`    // chunk only up to: sni (end of the server name) | all
	Delay    string `json:"delay,omitempty"`    // pause between pieces in ms, "5-15"
	Packets  int    `json:"packets,omitempty"`  // how many first writes to reshape (default 1)
}

func bp(v bool) *bool { return &v }

// Presets — ready profiles. Order is the order the client tries them in "auto pick".
var (
	Presets = map[string]Options{
		"sni-rec":    {Split: "sni", Records: bp(true), Delay: "5-15"},
		"sni":        {Split: "sni", Records: bp(false), Delay: "5-15"},
		"labels":     {Split: "labels", Records: bp(true), Delay: "10-20"},
		"rec-chunks": {Split: "chunks", Records: bp(true), Size: "30-80", Delay: "3-10"},
		"chunks":     {Split: "chunks", Records: bp(false), Size: "20-60", Delay: "3-10"},
		"first":      {Split: "first", Records: bp(false), Delay: "10-30"},
		"slow":       {Split: "chunks", Records: bp(false), Size: "1-4", Until: "sni", Delay: "15-40"},
	}
	Order = []string{"sni-rec", "sni", "labels", "rec-chunks", "chunks", "first", "slow"}
)

// Plan is a validated set of parameters.
type Plan struct {
	Split     string
	Records   bool
	Segments  bool
	SizeMin   int
	SizeMax   int
	UntilSNI  bool
	DelayMin  time.Duration
	DelayMax  time.Duration
	Packets   int
	MaxPieces int
}

func rng(s string, def [2]int, lo, hi int, what string) ([2]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return def, nil
	}
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		b = a
	}
	x, err1 := strconv.Atoi(strings.TrimSpace(a))
	y, err2 := strconv.Atoi(strings.TrimSpace(b))
	if err1 != nil || err2 != nil || x < lo || y > hi || x > y {
		return def, fmt.Errorf("unblock: bad %s %q (expected a-b within %d-%d)", what, s, lo, hi)
	}
	return [2]int{x, y}, nil
}

// Build merges the preset with manual fields and validates the result.
func Build(o Options) (*Plan, error) {
	base := Options{}
	if o.Profile != "" {
		p, ok := Presets[o.Profile]
		if !ok {
			return nil, fmt.Errorf("unblock: unknown profile %q", o.Profile)
		}
		base = p
	}
	pick := func(a, b string) string {
		if a != "" {
			return a
		}
		return b
	}
	split := pick(o.Split, base.Split)
	switch split {
	case "sni", "labels", "first", "chunks", "none":
	case "":
		split = "sni"
	default:
		return nil, fmt.Errorf("unblock: unknown split %q", split)
	}
	p := &Plan{Split: split, Segments: true, Packets: 1, MaxPieces: 64}
	if r := o.Records; r != nil {
		p.Records = *r
	} else if base.Records != nil {
		p.Records = *base.Records
	}
	if s := o.Segments; s != nil {
		p.Segments = *s
	} else if base.Segments != nil {
		p.Segments = *base.Segments
	}
	size, err := rng(pick(o.Size, base.Size), [2]int{20, 60}, 1, 4096, "size")
	if err != nil {
		return nil, err
	}
	delay, err := rng(pick(o.Delay, base.Delay), [2]int{5, 15}, 0, 1000, "delay")
	if err != nil {
		return nil, err
	}
	p.SizeMin, p.SizeMax = size[0], size[1]
	p.DelayMin, p.DelayMax = time.Duration(delay[0])*time.Millisecond, time.Duration(delay[1])*time.Millisecond
	switch pick(o.Until, base.Until) {
	case "sni":
		p.UntilSNI = true
	case "", "all":
	default:
		return nil, fmt.Errorf("unblock: unknown until %q", o.Until)
	}
	if n := o.Packets; n > 0 {
		p.Packets = min(n, 8)
	} else if base.Packets > 0 {
		p.Packets = base.Packets
	}
	if !p.Segments && !p.Records && p.Split != "none" {
		return nil, fmt.Errorf("unblock: with segments and records both off nothing would change")
	}
	return p, nil
}

func (p *Plan) delay() time.Duration {
	if p.DelayMax <= p.DelayMin {
		return p.DelayMin
	}
	return p.DelayMin + rand.N(p.DelayMax-p.DelayMin+1)
}

func (p *Plan) size() int {
	if p.SizeMax <= p.SizeMin {
		return p.SizeMin
	}
	return p.SizeMin + rand.IntN(p.SizeMax-p.SizeMin+1)
}

// tlsRecordEnd returns the end of the first TLS handshake record in b, or 0.
func tlsRecordEnd(b []byte) int {
	if len(b) < 5 || b[0] != 0x16 || b[1] != 0x03 {
		return 0
	}
	end := 5 + int(binary.BigEndian.Uint16(b[3:5]))
	if end > len(b) {
		return 0
	}
	return end
}

// Cuts returns split positions for one write (exported for tests and the self-test).
func (p *Plan) Cuts(b []byte) []int {
	recEnd := tlsRecordEnd(b)
	lo, hi := 1, len(b) // a cut at x means b[:x] | b[x:]
	if p.Records && recEnd > 0 {
		lo, hi = 6, recEnd
	}
	var cuts []int
	sn := findName(b)
	switch p.Split {
	case "none":
	case "sni":
		if sn == nil {
			return nil
		}
		cuts = append(cuts, sn.Index+max(1, sn.Length/2))
	case "labels":
		if sn == nil {
			return nil
		}
		at := sn.Index
		for _, label := range strings.Split(sn.ServerName, ".") {
			if len(label) > 0 {
				cuts = append(cuts, at+1+rand.IntN(len(label)))
			}
			at += len(label) + 1
		}
	case "first":
		cuts = append(cuts, lo)
	case "chunks":
		limit := hi
		if p.UntilSNI {
			if sn == nil {
				limit = min(hi, 64)
			} else {
				limit = min(hi, sn.Index+sn.Length+1)
			}
		}
		step := p.size
		if (limit-lo)/max(p.SizeMin, 1) > p.MaxPieces { // keep the number of packets sane
			even := (limit - lo + p.MaxPieces - 1) / p.MaxPieces
			step = func() int { return even }
		}
		for at := lo + step() - 1; at < limit; at += step() {
			cuts = append(cuts, at)
		}
	}
	out := cuts[:0]
	for _, c := range cuts {
		if c >= lo && c < hi {
			out = append(out, c)
		}
	}
	sort.Ints(out)
	uniq := out[:0]
	for i, c := range out {
		if i == 0 || c != out[i-1] {
			uniq = append(uniq, c)
		}
	}
	if len(uniq) > p.MaxPieces {
		uniq = uniq[:p.MaxPieces]
	}
	return uniq
}

// Pieces splits one write into what goes on the wire, in order.
func (p *Plan) Pieces(b []byte) [][]byte {
	cuts := p.Cuts(b)
	if len(cuts) == 0 {
		return nil
	}
	recEnd := tlsRecordEnd(b)
	var pieces [][]byte
	if p.Records && recEnd > 0 {
		prev := 5
		for _, x := range append(cuts, recEnd) {
			var rec bytes.Buffer
			rec.Write(b[:3])
			_ = binary.Write(&rec, binary.BigEndian, uint16(x-prev))
			rec.Write(b[prev:x])
			pieces = append(pieces, rec.Bytes())
			prev = x
		}
		if recEnd < len(b) { // whatever followed the hello in the same write
			pieces[len(pieces)-1] = append(pieces[len(pieces)-1], b[recEnd:]...)
		}
		if !p.Segments {
			return [][]byte{bytes.Join(pieces, nil)}
		}
		return pieces
	}
	if !p.Segments {
		return nil
	}
	prev := 0
	for _, x := range append(cuts, len(b)) {
		pieces = append(pieces, b[prev:x])
		prev = x
	}
	return pieces
}

// Conn reshapes the first writes; everything after goes through untouched.
type Conn struct {
	net.Conn
	plan    *Plan
	mu      sync.Mutex
	written int
}

func Wrap(c net.Conn, p *Plan) net.Conn {
	if c == nil || p == nil {
		return c
	}
	return &Conn{Conn: c, plan: p}
}

type noDelayer interface{ SetNoDelay(bool) error }

func (c *Conn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.written >= c.plan.Packets || len(b) == 0 {
		c.mu.Unlock()
		return c.Conn.Write(b)
	}
	c.written++
	defer c.mu.Unlock()
	pieces := c.plan.Pieces(b)
	if len(pieces) == 0 {
		return c.Conn.Write(b)
	}
	if len(pieces) == 1 {
		if _, err := c.Conn.Write(pieces[0]); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	noDelay(c.Conn)
	for i, piece := range pieces {
		if _, err := c.Conn.Write(piece); err != nil {
			return 0, err
		}
		if i < len(pieces)-1 {
			if d := c.plan.delay(); d > 0 {
				time.Sleep(d)
			}
		}
	}
	return len(b), nil
}

func (c *Conn) Upstream() any { return c.Conn }

// noDelay finds the socket under the layers: without this the system could put the pieces together again.
func noDelay(c net.Conn) {
	for c != nil {
		if x, ok := c.(noDelayer); ok {
			_ = x.SetNoDelay(true)
			return
		}
		switch x := c.(type) {
		case interface{ NetConn() net.Conn }:
			c = x.NetConn()
		case interface{ Upstream() any }:
			c, _ = x.Upstream().(net.Conn)
		default:
			return
		}
	}
}

// Registry: server address → plan. Xray dials through one global system dialer, so the "xray"
// outbound registers its server addresses here and the dialer looks them up.
var (
	regMu sync.RWMutex
	reg   = map[string]*Plan{}
)

func key(host string, port int) string {
	return strings.ToLower(strings.Trim(host, "[]")) + ":" + strconv.Itoa(port)
}

func Register(host string, port int, p *Plan) {
	regMu.Lock()
	reg[key(host, port)] = p
	regMu.Unlock()
}

// Lookup finds the plan for "host:port".
func Lookup(hostport string) *Plan {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil
	}
	n, _ := strconv.Atoi(port)
	regMu.RLock()
	defer regMu.RUnlock()
	return reg[key(host, n)]
}

func Registered() int {
	regMu.RLock()
	defer regMu.RUnlock()
	return len(reg)
}
