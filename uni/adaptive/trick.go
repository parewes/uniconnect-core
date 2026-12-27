package adaptive

import (
	"math/rand/v2"
	"slices"
	"strings"
)

// Strategy is how the beginning of a connection is sent so that a box on the way does not recognise it. The server always
// gets exactly what the program has sent.
//
// The ideas and most of the numbers are those of zapret by bol-van and of the collection by Flowseal; the code is our own, see NOTICE.
type Strategy struct {
	ID   string `json:"id"`
	Name string `json:"name"`

	// Before the real packet: whole fake ones.
	Fakes []Fake `json:"fakes,omitempty"`

	// TCP: how the real beginning is cut.
	Cut *Cut `json:"cut,omitempty"`

	// UDP.
	Grow   int  `json:"grow,omitempty"`   // so many zeros after the first packet: QUIC does not look at them
	Decoy  bool `json:"decoy,omitempty"`  // an empty packet of QUIC version 2
	Refuse bool `json:"refuse,omitempty"` // no QUIC at all: browsers go over to TCP at once
}

// Fake is a packet that only the box on the way believes.
type Fake struct {
	Host   string `json:"host,omitempty"` // a ClientHello for this site; empty: zeros
	Repeat int    `json:"repeat"`
	Fool   Fool   `json:"fool"` // TCP only: a fake of QUIC has a connection id of its own and hurts nobody
}

// The ways to cut.
const (
	cutSplit    = "split"    // in order
	cutDisorder = "disorder" // from the end to the beginning
	cutHost     = "host"     // a false name before and after the real one
	cutFaked    = "faked"    // zeros in place of every part before and after it
)

type Cut struct {
	Kind string   `json:"kind"`
	At   []string `json:"at,omitempty"` // see hello.place
	// Overlap puts so many bytes of a false hello in front of the first part, over what the server has had already: it cuts
	// them off, the box reads them.
	Overlap int    `json:"overlap,omitempty"`
	Host    string `json:"host,omitempty"` // of the false hello or name
	Repeat  int    `json:"repeat,omitempty"`
	Fool    Fool   `json:"fool,omitzero"` // of the fakes between the parts
	ZeroID  bool   `json:"zero_id,omitempty"`
}

const (
	decoyHost = "www.google.com"
	// segment is the longest piece we make: it passes everywhere, PPPoE and tunnels included.
	segment = 1360
)

var (
	past = Fool{Time: 600000}
	old  = Fool{Seq: 10000, Ack: 66000}
	both = Fool{Time: 600000, MD5: true}
)

// strategies are tried in this order: different ways first, then their variants. Those with an overlap come later: the
// servers of some big sites (seen at the CDNs of Spotify and Roblox) do not always take it. What does not suit a connection
// (no timestamps) is skipped, see Strategy.fits.
var tcpStrategies = []Strategy{
	{ID: "fake-old", Name: "Подмена и перестановка", Fakes: []Fake{{Repeat: 11, Fool: old}, {Host: decoyHost, Repeat: 11, Fool: old}}, Cut: &Cut{Kind: cutDisorder, At: []string{"1", "midsld"}}},
	{ID: "host-past", Name: "Ложное имя сайта", Cut: &Cut{Kind: cutHost, Host: decoyHost, Repeat: 4, Fool: past}},
	{ID: "fake-past", Name: "Подмена пакетов", Fakes: []Fake{{Host: decoyHost, Repeat: 8, Fool: past}}},
	{ID: "faked-old", Name: "Ложные фрагменты", Fakes: []Fake{{Host: decoyHost, Repeat: 8, Fool: old}}, Cut: &Cut{Kind: cutFaked, At: []string{"midsld"}, Repeat: 6, Fool: old}},
	{ID: "disorder", Name: "Перестановка частей", Cut: &Cut{Kind: cutDisorder, At: []string{"1", "midsld-1"}, ZeroID: true}},
	{ID: "overlap", Name: "Разрезание с наложением", Cut: &Cut{Kind: cutSplit, At: []string{"1"}, Overlap: 681, Host: decoyHost}},
	{ID: "overlap-many", Name: "Разрезание с наложением на много частей", Cut: &Cut{Kind: cutSplit, At: []string{"2", "sld+2", "midsld+2", "endhost-3"}, Overlap: 600, Host: decoyHost}},
	{ID: "fake-overlap", Name: "Подмена и разрезание", Fakes: []Fake{{Host: decoyHost, Repeat: 8, Fool: past}}, Cut: &Cut{Kind: cutSplit, At: []string{"1"}, Overlap: 681, Host: decoyHost}},
	{ID: "host-old", Name: "Ложное имя сайта, старые номера", Cut: &Cut{Kind: cutHost, Host: decoyHost, Repeat: 4, Fool: old}},
	{ID: "fake-old-many", Name: "Подмена и разрезание на много частей", Fakes: []Fake{{Repeat: 6, Fool: old}, {Host: decoyHost, Repeat: 6, Fool: old}},
		Cut: &Cut{Kind: cutSplit, At: []string{"sld", "sld+3", "endhost-1"}, Overlap: 600, Host: decoyHost, ZeroID: true}},
	{ID: "faked-past", Name: "Ложные фрагменты, старое время", Fakes: []Fake{{Host: decoyHost, Repeat: 6, Fool: past}}, Cut: &Cut{Kind: cutFaked, At: []string{"midsld"}, Repeat: 6, Fool: past}},
	{ID: "host-signed", Name: "Ложное имя сайта с подписью", Cut: &Cut{Kind: cutHost, Host: "ozon.ru", Repeat: 4, Fool: both}},
	{ID: "overlap-2", Name: "Разрезание с наложением, вариант 2", Cut: &Cut{Kind: cutSplit, At: []string{"2"}, Overlap: 652, Host: decoyHost, ZeroID: true}},
	{ID: "split", Name: "Разрезание", Cut: &Cut{Kind: cutSplit, At: []string{"2", "midsld"}}},
}

var quicStrategies = []Strategy{
	{ID: "quic-fake", Name: "Подмена QUIC", Fakes: []Fake{{Host: decoyHost, Repeat: 6}}},
	{ID: "quic-grow", Name: "Подмена и длина QUIC", Fakes: []Fake{{Host: decoyHost, Repeat: 5}}, Grow: 32},
	{ID: "quic-many", Name: "Много подмен QUIC", Fakes: []Fake{{Host: decoyHost, Repeat: 11}}},
	{ID: "quic-decoy", Name: "Подмена и другая версия QUIC", Fakes: []Fake{{Host: decoyHost, Repeat: 6}}, Decoy: true},
	{ID: "quic-off", Name: "Без QUIC", Refuse: true},
}

// voiceStrategy is the only one: whether a call works cannot be checked without a call.
var voiceStrategy = Strategy{ID: "voice", Name: "Подмена перед голосом", Fakes: []Fake{{Host: decoyHost, Repeat: 6}}}

func find(list []Strategy, id string) *Strategy {
	for i := range list {
		if list[i].ID == id {
			return &list[i]
		}
	}
	return nil
}

// fits says whether the strategy is safe for this connection: every fake has to be one that the server throws away.
func (s *Strategy) fits(p *packet) bool {
	for _, f := range s.Fakes {
		if p.proto == protoTCP && !f.Fool.usable(p) {
			return false
		}
	}
	return s.Cut == nil || s.Cut.Kind != cutHost && s.Cut.Kind != cutFaked || s.Cut.Fool.usable(p)
}

// tcp makes the packets to send instead of the beginning of a connection. p is its first packet, data everything it says
// in the beginning, last whether p's flags belong to the end of data. nil: this strategy cannot do anything here.
func (s *Strategy) tcp(p *packet, data []byte, h *hello) [][]byte {
	if !s.fits(p) {
		return nil
	}
	var out [][]byte
	zeroID := s.Cut != nil && s.Cut.ZeroID
	send := func(b []byte, at int, last bool, fool *Fool, times int) {
		for len(b) > 0 {
			n := min(len(b), segment)
			for range max(1, times) {
				out = append(out, p.remake(change{payload: b[:n], shift: at, last: last && n == len(b), zeroID: zeroID, fool: fool}))
			}
			b, at = b[n:], at+n
		}
	}
	for _, f := range s.Fakes {
		b := make([]byte, 4)
		if f.Host != "" {
			var err error
			if b, err = fakeTLS(f.Host, h.session); err != nil {
				return nil
			}
		}
		send(b, 0, false, &f.Fool, f.Repeat)
	}
	c := s.Cut
	if c == nil {
		send(data, 0, true, nil, 1)
		return out
	}
	switch c.Kind {
	case cutHost:
		if h.to <= h.from {
			return nil
		}
		name := falseName(c.Host, h.to-h.from)
		send(data[:h.from], 0, false, nil, 1)
		send(name, h.from, false, &c.Fool, c.Repeat)
		send(data[h.from:h.to], h.from, h.to == len(data), nil, 1)
		send(name, h.from, false, &c.Fool, c.Repeat)
		send(data[h.to:], h.to, true, nil, 1)
		return out
	}
	var at []int
	for _, x := range c.At {
		if i, ok := h.place(x, len(data)); ok && !slices.Contains(at, i) {
			at = append(at, i)
		}
	}
	slices.Sort(at)
	if len(at) == 0 {
		return nil
	}
	edges := append(append([]int{0}, at...), len(data))
	type part struct{ from, to int }
	var parts []part
	for i := range len(edges) - 1 {
		parts = append(parts, part{edges[i], edges[i+1]})
	}
	switch c.Kind {
	case cutSplit:
		for i, x := range parts {
			b, from := data[x.from:x.to], x.from
			if i == 0 && c.Overlap > 0 {
				b, from = append(pattern(c.Host, c.Overlap), b...), -c.Overlap
			}
			send(b, from, x.to == len(data), nil, 1)
		}
	case cutDisorder:
		for _, x := range slices.Backward(parts) {
			send(data[x.from:x.to], x.from, x.to == len(data), nil, 1)
		}
	case cutFaked:
		for i, x := range parts {
			zeros := make([]byte, x.to-x.from)
			send(zeros, x.from, false, &c.Fool, c.Repeat)
			send(data[x.from:x.to], x.from, x.to == len(data), nil, 1)
			if i < len(parts)-1 { // after the last one the box has nothing to wait for
				send(zeros, x.from, false, &c.Fool, c.Repeat)
			}
		}
	default:
		return nil
	}
	return out
}

// pattern is the beginning of a false hello, repeated if it is too short.
func pattern(host string, size int) []byte {
	b, err := fakeTLS(host, nil)
	if err != nil {
		return make([]byte, size)
	}
	out := make([]byte, 0, size)
	for len(out) < size {
		out = append(out, b[:min(len(b), size-len(out))]...)
	}
	return out
}

// falseName is a name of the same length: "x7k2.google.com".
func falseName(like string, size int) []byte {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	if size < len(like)+2 { // "www.google.com" is too long: "e.com" would do
		if i := strings.IndexByte(like, '.'); i >= 0 && strings.Count(like, ".") > 1 {
			return falseName(like[i+1:], size)
		}
		out := make([]byte, size)
		for i := range out {
			out[i] = letters[rand.IntN(26)]
		}
		if size > 4 {
			copy(out[size-4:], ".com")
		}
		return out
	}
	out := make([]byte, size)
	for i := range out {
		out[i] = letters[rand.IntN(len(letters))]
	}
	out[0] = letters[rand.IntN(26)]
	copy(out[size-len(like):], like)
	out[size-len(like)-1] = '.'
	return out
}

// udp makes the packets to send instead of the first one of a conversation.
func (s *Strategy) udp(p *packet) [][]byte {
	if s.Refuse {
		return [][]byte{}
	}
	var out [][]byte
	for _, f := range s.Fakes {
		b, err := fakeQUIC(f.Host)
		if err != nil {
			return nil
		}
		for range max(1, f.Repeat) {
			out = append(out, p.remake(change{payload: b}))
		}
	}
	data := p.payload()
	if s.Decoy {
		out = append(out, p.remake(change{payload: decoy()}))
	}
	if s.Grow > 0 && len(data)+s.Grow <= 1400 {
		data = append(slices.Clone(data), make([]byte, s.Grow)...)
	}
	return append(out, p.remake(change{payload: data}))
}

// decoy looks like the first packet of a connection of QUIC version 2; there is nothing in it. Its connection ids are its
// own: with those of the real one a server takes it for the beginning and does not listen to the real one.
func decoy() []byte {
	out := make([]byte, 1200)
	copy(out, []byte{0xd0, 0x6b, 0x33, 0x43, 0xcf, 8})
	out[14] = 8
	for i := range 8 {
		out[6+i], out[15+i] = byte(rand.Uint32()), byte(rand.Uint32())
	}
	return out
}
