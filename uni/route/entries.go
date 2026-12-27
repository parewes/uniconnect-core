package route

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// Set is a big list kept in a file of its own (geosite, geoip).
type Set interface {
	// Match is asked with a domain name or with an address, never with both.
	Match(domain string, ip netip.Addr) bool
}

// Sets opens a list by its name: "geosite:openai", "geoip:ru".
type Sets func(name string) (Set, error)

// List is a list of strings; in JSON a single value may stand for it, and numbers are fine.
type List []string

func (l *List) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	*l = nil
	for _, x := range list {
		switch x := x.(type) {
		case nil:
		case string:
			*l = append(*l, x)
		case float64:
			*l = append(*l, strconv.FormatFloat(x, 'f', -1, 64))
		default:
			return fmt.Errorf("a string or a number is expected, not %v", x)
		}
	}
	return nil
}

// Host brings a domain name to the form it has in DNS and TLS: lower case, punycode, no dot at the end.
func Host(s string) string {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if a, err := idna.Punycode.ToASCII(s); err == nil {
		return a
	}
	return s
}

func prefix(s string) (netip.Prefix, bool) {
	s = strings.Trim(strings.TrimSpace(s), "[]")
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap().WithZone("")
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	return p.Masked(), err == nil
}

// Private addresses are the local network and this machine: they never go through a server on their own.
func Private(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

type named[T any] struct {
	v    T
	name string // the entry as it was written
}

// addresses are the domains and the IP networks of one rule or service.
type addresses struct {
	full, suffix, below map[string]string
	keyword             []named[string]
	regex               []named[*regexp.Regexp]
	nets                []named[netip.Prefix]
	domainSets, ipSets  []named[Set]
	private             bool
}

func (a *addresses) empty() bool { return !a.hasDomain() && !a.hasIP() }

func (a *addresses) hasDomain() bool {
	return len(a.full)+len(a.suffix)+len(a.below)+len(a.keyword)+len(a.regex)+len(a.domainSets) > 0
}

func (a *addresses) hasIP() bool { return a.private || len(a.nets)+len(a.ipSets) > 0 }

func put(m *map[string]string, k, v string) {
	if *m == nil {
		*m = map[string]string{}
	}
	if _, ok := (*m)[k]; !ok {
		(*m)[k] = v
	}
}

// ErrNoSet: there is no such list. The rest of the rule works without it.
var ErrNoSet = errors.New("the list is not here")

// add understands
//
//	example.com, domain:example.com   the site and everything below it
//	*.example.com                     only what is below it
//	full:www.example.com              this name alone
//	keyword:example                   names with this inside
//	regexp:^cdn\d+\.example\.com$
//	1.2.3.4, 10.0.0.0/8, 2001:db8::/32
//	geoip:private                     the local network
//	geosite:openai, geoip:ru          lists in files
func (a *addresses) add(entry string, sets Sets) error {
	e := strings.TrimSpace(entry)
	if e == "" {
		return nil
	}
	if p, ok := prefix(e); ok {
		a.nets = append(a.nets, named[netip.Prefix]{p, e})
		return nil
	}
	kind, rest, ok := strings.Cut(e, ":")
	if !ok {
		kind, rest = "domain", e
		if below, cut := strings.CutPrefix(e, "*."); cut {
			kind, rest = "below", below
		}
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return fmt.Errorf("%q is empty", entry)
	}
	switch kind = strings.ToLower(kind); kind {
	case "domain", "full", "below":
		h := Host(rest)
		if strings.ContainsAny(h, "*/ :\\") {
			return fmt.Errorf("%q is not a domain name", entry)
		}
		put(map[string]*map[string]string{"domain": &a.suffix, "full": &a.full, "below": &a.below}[kind], h, e)
	case "keyword":
		a.keyword = append(a.keyword, named[string]{strings.ToLower(rest), e})
	case "regexp":
		re, err := regexp.Compile(rest)
		if err != nil {
			return fmt.Errorf("%q: %w", entry, err)
		}
		a.regex = append(a.regex, named[*regexp.Regexp]{re, e})
	case "geosite", "geoip":
		if kind == "geoip" && strings.EqualFold(rest, "private") {
			a.private = true
			return nil
		}
		if sets == nil {
			return fmt.Errorf("%s: %w", e, ErrNoSet)
		}
		s, err := sets(kind + ":" + strings.ToLower(rest))
		if err != nil {
			return fmt.Errorf("%s: %w", e, err)
		}
		if kind == "geosite" {
			a.domainSets = append(a.domainSets, named[Set]{s, e})
		} else {
			a.ipSets = append(a.ipSets, named[Set]{s, e})
		}
	default:
		return fmt.Errorf("%q: unknown kind of address", entry)
	}
	return nil
}

// domain returns how exactly the entry fits (0: nothing fits) and the entry: a full name is better than a long domain, a
// long domain better than a short one, a pattern better than a list.
func (a *addresses) domain(d string) (exact int, by string) {
	if d == "" {
		return 0, ""
	}
	if n, ok := a.full[d]; ok {
		return 10000, n
	}
	for s := d; ; {
		if n, ok := a.suffix[s]; ok {
			return 1000 + len(s), n
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			break
		}
		s = s[i+1:]
		if n, ok := a.below[s]; ok {
			return 1000 + len(s), n
		}
	}
	for _, k := range a.keyword {
		if strings.Contains(d, k.v) && len(k.v) > exact-500 {
			exact, by = 500+len(k.v), k.name
		}
	}
	if exact > 0 {
		return
	}
	for _, r := range a.regex {
		if r.v.MatchString(d) {
			return 400, r.name
		}
	}
	for _, s := range a.domainSets {
		if s.v.Match(d, netip.Addr{}) {
			return 300, s.name
		}
	}
	return 0, ""
}

// ip is the same for an address: the longer the prefix, the better.
func (a *addresses) ip(ip netip.Addr) (exact int, by string) {
	if !ip.IsValid() {
		return 0, ""
	}
	ip = ip.Unmap()
	for _, n := range a.nets {
		if n.v.Contains(ip) {
			if e := 10 + n.v.Bits() + 128 - ip.BitLen(); e > exact {
				exact, by = e, n.name
			}
		}
	}
	if exact > 0 {
		return
	}
	for _, s := range a.ipSets {
		if s.v.Match("", ip) {
			return 5, s.name
		}
	}
	if a.private && Private(ip) {
		return 1, "geoip:private"
	}
	return 0, ""
}

// apps are programs: by the name of the file or by the path.
type apps struct {
	names map[string]string
	paths map[string]string
	dirs  []named[string]
}

func (a *apps) empty() bool { return len(a.names)+len(a.paths)+len(a.dirs) == 0 }

func slashes(s string) string { return strings.ToLower(strings.ReplaceAll(s, `\`, "/")) }

func (a *apps) addName(s string) {
	if n := strings.ToLower(strings.TrimSpace(s)); n != "" {
		put(&a.names, n, s)
	}
}

// addPath: a path that ends in a slash (or in "\*") means everything in the folder.
func (a *apps) addPath(s string) {
	p := strings.TrimSuffix(slashes(strings.TrimSpace(s)), "*")
	switch {
	case p == "":
	case strings.HasSuffix(p, "/"):
		a.dirs = append(a.dirs, named[string]{p, s})
	default:
		put(&a.paths, p, s)
	}
}

func (a *apps) match(path string) (exact int, by string) {
	if path == "" || a.empty() {
		return 0, ""
	}
	path = slashes(path)
	if n, ok := a.paths[path]; ok {
		return 10000, n
	}
	for _, d := range a.dirs {
		if strings.HasPrefix(path, d.v) && 1000+len(d.v) > exact {
			exact, by = 1000+len(d.v), d.name
		}
	}
	if exact > 0 {
		return
	}
	name := path[strings.LastIndexByte(path, '/')+1:]
	if n, ok := a.names[name]; ok {
		return 100, n
	}
	if n, ok := a.names[name+".exe"]; ok { // the catalog has the names of Windows
		return 100, n
	}
	return 0, ""
}
