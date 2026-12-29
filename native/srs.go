package native

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// Lists of sites and addresses in the binary format of sing-box (rule-set, versions 1 to 5) or in its JSON. The program that
// brings them has them in this format already. The reader is our own; the names are a trie of bits (LOUDS) as in
// github.com/openacid/succinct, and they are searched as they lie in the file: a list of a hundred thousand names takes one
// or two megabytes.

// openSets reads "geosite:openai" from geosite-openai.srs or geosite-openai.json. A list is read once.
func openSets(dir string) route.Sets {
	open := map[string]route.Set{}
	return func(name string) (route.Set, error) {
		if s := open[name]; s != nil {
			return s, nil
		}
		base := strings.ReplaceAll(name, ":", "-")
		if strings.ContainsAny(base, `/\`) || strings.Contains(base, "..") {
			return nil, fmt.Errorf("bad name of a list %q", name)
		}
		s, err := readSet(filepath.Join(dir, base))
		if errors.Is(err, route.ErrNoSet) {
			return nil, err
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		open[name] = s
		return s, nil
	}
}

func readSet(base string) (route.Set, error) {
	raw, err := os.ReadFile(base + ".srs")
	if err == nil {
		return parseSRS(raw)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if raw, err = os.ReadFile(base + ".json"); err == nil {
		return parseSource(raw)
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, route.ErrNoSet
	}
	return nil, err
}

// list matches if one of its rules does.
type list []*listRule

func (l list) Match(domain string, ip netip.Addr) bool {
	return slices.ContainsFunc(l, func(r *listRule) bool { return r.match(domain, ip) })
}

type listRule struct {
	// a plain rule
	names    *trie
	exact    map[string]bool
	below    []string // ".example.com"
	keywords []string
	regexes  []*regexp.Regexp
	nets     ranges
	never    bool // it also asks about something that a list is not asked about here: a port, a program

	// a rule made of others
	parts []*listRule
	all   bool // every part has to match, not one

	invert bool
}

func (r *listRule) match(domain string, ip netip.Addr) bool {
	found := false
	switch {
	case r.parts != nil:
		one := func(p *listRule) bool { return p.match(domain, ip) }
		if r.all {
			found = !slices.ContainsFunc(r.parts, func(p *listRule) bool { return !one(p) })
		} else {
			found = slices.ContainsFunc(r.parts, one)
		}
	case r.never:
	case domain != "":
		found = r.name(domain)
	default:
		found = r.nets.has(ip)
	}
	return found != r.invert
}

func (r *listRule) name(d string) bool {
	return r.names != nil && r.names.has(d) || r.exact[d] ||
		slices.ContainsFunc(r.below, func(s string) bool { return strings.HasSuffix(d, s) }) ||
		slices.ContainsFunc(r.keywords, func(s string) bool { return strings.Contains(d, s) }) ||
		slices.ContainsFunc(r.regexes, func(x *regexp.Regexp) bool { return x.MatchString(d) })
}

// ---------- the binary format ----------

const (
	itemQueryType = iota
	itemNetwork
	itemDomain
	itemKeyword
	itemRegex
	itemSourceIP
	itemIP
	itemSourcePort
	itemSourcePortRange
	itemPort
	itemPortRange
	itemProgram
	itemProgramPath
	itemPackage
	itemWiFi
	itemWiFiStation
	itemAdGuard
	itemProgramPathRegex
	itemNetworkType
	itemExpensive
	itemConstrained
	itemInterfaceAddress
	itemDefaultAddress
	itemPackageRegex
	itemEnd = 0xff

	newestSRS = 5
	mostItems = 8 << 20 // of anything: a damaged file must not take all of the memory
	deepest   = 16
)

type srsReader struct{ *bufio.Reader }

func parseSRS(raw []byte) (list, error) {
	if len(raw) < 4 || string(raw[:3]) != "SRS" {
		return nil, errors.New("this is not a list")
	}
	if raw[3] > newestSRS {
		return nil, fmt.Errorf("a list of the version %d is not known", raw[3])
	}
	z, err := zlib.NewReader(bytes.NewReader(raw[4:]))
	if err != nil {
		return nil, err
	}
	r := srsReader{bufio.NewReader(z)}
	n, err := r.count()
	if err != nil {
		return nil, err
	}
	var out list
	for range n {
		x, err := r.rule(0)
		if err != nil {
			return nil, noEOF(err)
		}
		out = append(out, x)
	}
	return out, nil
}

func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (r srsReader) count() (int, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return 0, err
	}
	if n > mostItems {
		return 0, errors.New("the list is damaged")
	}
	return int(n), nil
}

func (r srsReader) bytes() ([]byte, error) {
	n, err := r.count()
	if err != nil {
		return nil, err
	}
	b := make([]byte, n)
	_, err = io.ReadFull(r, b)
	return b, err
}

func (r srsReader) strings() ([]string, error) {
	n, err := r.count()
	if err != nil {
		return nil, err
	}
	var out []string
	for range n {
		b, err := r.bytes()
		if err != nil {
			return nil, err
		}
		out = append(out, string(b))
	}
	return out, nil
}

func (r srsReader) words() ([]uint64, error) {
	n, err := r.count()
	if err != nil {
		return nil, err
	}
	out := make([]uint64, n)
	var b [8]byte
	for i := range out {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		out[i] = binary.BigEndian.Uint64(b[:])
	}
	return out, nil
}

// skip goes over n numbers of so many bytes.
func (r srsReader) skip(size int) error {
	n, err := r.count()
	if err == nil {
		_, err = io.CopyN(io.Discard, r, int64(n)*int64(size))
	}
	return err
}

func (r srsReader) rule(depth int) (*listRule, error) {
	if depth > deepest {
		return nil, errors.New("the rules of the list are too deep in each other")
	}
	kind, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	switch kind {
	case 0:
		return r.plainRule()
	case 1:
		return r.madeOf(depth)
	}
	return nil, fmt.Errorf("unknown kind of a rule %d", kind)
}

func (r srsReader) madeOf(depth int) (*listRule, error) {
	mode, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if mode > 1 {
		return nil, fmt.Errorf("unknown way %d to put rules together", mode)
	}
	n, err := r.count()
	if err != nil {
		return nil, err
	}
	out := &listRule{all: mode == 0, parts: []*listRule{}}
	for range n {
		p, err := r.rule(depth + 1)
		if err != nil {
			return nil, err
		}
		out.parts = append(out.parts, p)
	}
	invert, err := r.ReadByte()
	out.invert = invert != 0
	return out, err
}

func (r srsReader) plainRule() (*listRule, error) {
	out := &listRule{}
	for {
		item, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		switch item {
		case itemDomain:
			out.names, err = r.trie()
		case itemKeyword:
			out.keywords, err = r.strings()
		case itemRegex:
			var all []string
			if all, err = r.strings(); err == nil {
				out.regexes, err = compile(all)
			}
		case itemIP:
			out.nets, err = r.ranges()
		case itemEnd:
			invert, err := r.ReadByte()
			out.invert = invert != 0
			return out, err

		// what a list is not asked about here
		case itemSourceIP:
			out.never = true
			_, err = r.ranges()
		case itemQueryType, itemSourcePort, itemPort:
			out.never = true
			err = r.skip(2)
		case itemNetworkType:
			out.never = true
			err = r.skip(1)
		case itemNetwork, itemSourcePortRange, itemPortRange, itemProgram, itemProgramPath, itemPackage, itemWiFi, itemWiFiStation, itemProgramPathRegex, itemPackageRegex:
			out.never = true
			_, err = r.strings()
		case itemExpensive, itemConstrained:
			out.never = true
		case itemAdGuard, itemInterfaceAddress, itemDefaultAddress:
			return nil, errors.New("this kind of list " + notKnown)
		default:
			return nil, fmt.Errorf("unknown part %d of a rule", item)
		}
		if err != nil {
			return nil, err
		}
	}
}

func compile(all []string) (out []*regexp.Regexp, err error) {
	for _, s := range all {
		x, err := regexp.Compile(s)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, nil
}

// ---------- addresses ----------

// ranges are sorted and do not overlap.
type ranges struct {
	v4 [][2]uint32
	v6 [][2][16]byte
}

func (r srsReader) ranges() (out ranges, err error) {
	version, err := r.ReadByte()
	if err != nil {
		return out, err
	}
	if version != 1 {
		return out, fmt.Errorf("addresses of the version %d are not known", version)
	}
	var b [8]byte
	if _, err = io.ReadFull(r, b[:]); err != nil {
		return out, err
	}
	n := binary.BigEndian.Uint64(b[:])
	if n > mostItems {
		return out, errors.New("the list is damaged")
	}
	for range n {
		from, err := r.bytes()
		if err != nil {
			return out, err
		}
		to, err := r.bytes()
		if err != nil {
			return out, err
		}
		switch {
		case len(from) == 4 && len(to) == 4:
			out.v4 = append(out.v4, [2]uint32{binary.BigEndian.Uint32(from), binary.BigEndian.Uint32(to)})
		case len(from) == 16 && len(to) == 16:
			out.v6 = append(out.v6, [2][16]byte{[16]byte(from), [16]byte(to)})
		default:
			return out, errors.New("the list is damaged")
		}
	}
	out.sort()
	return out, nil
}

func (r *ranges) sort() {
	slices.SortFunc(r.v4, func(a, b [2]uint32) int { return cmp.Compare(a[0], b[0]) })
	slices.SortFunc(r.v6, func(a, b [2][16]byte) int { return bytes.Compare(a[0][:], b[0][:]) })
}

func (r *ranges) has(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	if ip = ip.Unmap(); ip.Is4() {
		b := ip.As4()
		x := binary.BigEndian.Uint32(b[:])
		i := sort.Search(len(r.v4), func(i int) bool { return r.v4[i][0] > x }) // the first that begins after it
		return i > 0 && x <= r.v4[i-1][1]
	}
	x := ip.As16()
	i := sort.Search(len(r.v6), func(i int) bool { return bytes.Compare(r.v6[i][0][:], x[:]) > 0 })
	return i > 0 && bytes.Compare(x[:], r.v6[i-1][1][:]) <= 0
}

// ---------- names ----------

// trie has the names from the end to the beginning. The nodes are numbered level by level; bits says how many children each
// of them has: a zero for a child, then a one. labels are the letters of the children in the same order. The end of a name
// may be one of two marks: anything may go on from here, or the name itself and everything below it.
type trie struct {
	leaves, bits []uint64
	labels       []byte
	ones         []uint32 // how many ones there are before every word of bits
	size         int      // of bits
}

const (
	anythingOn = '\r' // ".example.com": what is below it
	andBelow   = '\n' // "example.com" and what is below it
)

func (r srsReader) trie() (*trie, error) {
	if _, err := r.ReadByte(); err != nil { // reserved
		return nil, err
	}
	t := &trie{}
	var err error
	if t.leaves, err = r.words(); err != nil {
		return nil, err
	}
	if t.bits, err = r.words(); err != nil {
		return nil, err
	}
	if t.labels, err = r.bytes(); err != nil {
		return nil, err
	}
	return t, t.prepare()
}

func (t *trie) prepare() error {
	t.ones = make([]uint32, len(t.bits)+1)
	for i, w := range t.bits {
		t.ones[i+1] = t.ones[i] + uint32(bits.OnesCount64(w))
		if w != 0 {
			t.size = i<<6 + 64 - bits.LeadingZeros64(w)
		}
	}
	// every node but the first is somebody's child
	if nodes := int(t.ones[len(t.bits)]); nodes != len(t.labels)+1 || t.size != nodes+len(t.labels) {
		return errors.New("the names of the list are damaged")
	}
	return nil
}

func (t *trie) leaf(node int) bool {
	w := node >> 6
	return w < len(t.leaves) && t.leaves[w]>>(node&63)&1 != 0
}

func (t *trie) one(i int) bool { return i >= t.size || t.bits[i>>6]>>(i&63)&1 != 0 }

// children is where the children of the node begin: after the one that ends those of the node before it.
func (t *trie) children(node int) int {
	if node == 0 {
		return 0
	}
	w := sort.Search(len(t.bits), func(i int) bool { return int(t.ones[i+1]) >= node })
	word := t.bits[w]
	for range node - int(t.ones[w]) - 1 {
		word &= word - 1
	}
	return w<<6 + bits.TrailingZeros64(word) + 1
}

// child is the number of the node behind the zero at i: so many zeros there are up to it.
func (t *trie) child(i int) int {
	i++
	ones := int(t.ones[i>>6])
	if n := i & 63; n != 0 {
		ones += bits.OnesCount64(t.bits[i>>6] & (1<<n - 1))
	}
	return i - ones
}

func (t *trie) has(name string) bool {
	node := 0
	for name != "" {
		_, size := utf8.DecodeLastRuneInString(name)
		letter := name[len(name)-size:]
		name = name[:len(name)-size]
		for j := range len(letter) {
			c := letter[j]
			next := -1
			for i := t.children(node); !t.one(i); i++ {
				label := t.labels[i-node]
				if label == anythingOn || label == andBelow && c == '.' && t.leaf(t.child(i)) {
					return true
				}
				if label == c {
					next = t.child(i)
					break
				}
			}
			if next < 0 {
				return false
			}
			node = next
		}
	}
	if t.leaf(node) {
		return true
	}
	for i := t.children(node); !t.one(i); i++ {
		if label := t.labels[i-node]; label == anythingOn || label == andBelow {
			return true
		}
	}
	return false
}

// ---------- the JSON of sing-box ----------

type sourceRule struct {
	Type    string     `json:"type"`
	Domain  route.List `json:"domain"`
	Suffix  route.List `json:"domain_suffix"`
	Keyword route.List `json:"domain_keyword"`
	Regex   route.List `json:"domain_regex"`
	IP      route.List `json:"ip_cidr"`
	Invert  bool       `json:"invert"`
}

func parseSource(raw []byte) (list, error) {
	var f struct {
		Version int          `json:"version"`
		Rules   []sourceRule `json:"rules"`
	}
	if err := strict(plain(raw), &f); err != nil {
		return nil, err
	}
	var out list
	for _, s := range f.Rules {
		if s.Type != "" && s.Type != "default" {
			return nil, fmt.Errorf("a rule of the type %q in JSON %s", s.Type, notKnown)
		}
		r := &listRule{exact: map[string]bool{}, keywords: s.Keyword, invert: s.Invert}
		for _, d := range s.Domain {
			r.exact[d] = true
		}
		for _, d := range s.Suffix {
			if !strings.HasPrefix(d, ".") {
				r.exact[d] = true
				d = "." + d
			}
			r.below = append(r.below, d)
		}
		var err error
		if r.regexes, err = compile(s.Regex); err != nil {
			return nil, err
		}
		for _, a := range s.IP {
			if err := r.nets.add(a); err != nil {
				return nil, err
			}
		}
		r.nets.sort()
		r.nets.merge()
		out = append(out, r)
	}
	return out, nil
}

func (r *ranges) add(s string) error {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return fmt.Errorf("bad address %q", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = p.Masked()
	if p.Addr().Is4() {
		b := p.Addr().As4()
		from := binary.BigEndian.Uint32(b[:])
		r.v4 = append(r.v4, [2]uint32{from, from | uint32(uint64(1)<<(32-p.Bits())-1)})
		return nil
	}
	from := p.Addr().As16()
	to := from
	for i := p.Bits(); i < 128; i++ {
		to[i/8] |= 1 << (7 - i%8)
	}
	r.v6 = append(r.v6, [2][16]byte{from, to})
	return nil
}

// merge puts overlapping ranges together; they are sorted.
func (r *ranges) merge() {
	v4 := r.v4[:0]
	for _, x := range r.v4 {
		if n := len(v4); n > 0 && x[0] <= v4[n-1][1] {
			v4[n-1][1] = max(v4[n-1][1], x[1])
		} else {
			v4 = append(v4, x)
		}
	}
	r.v4 = v4
	v6 := r.v6[:0]
	for _, x := range r.v6 {
		if n := len(v6); n > 0 && bytes.Compare(x[0][:], v6[n-1][1][:]) <= 0 {
			if bytes.Compare(x[1][:], v6[n-1][1][:]) > 0 {
				v6[n-1][1] = x[1]
			}
		} else {
			v6 = append(v6, x)
		}
	}
	r.v6 = v6
}
