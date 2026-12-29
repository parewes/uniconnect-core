// Package importer turns servers written for other programs into the format of UniConnect: configs of the core as they
// have been so far (sing-box JSON with the types "xray" and "clash"), outbounds of Xray, proxies of Clash / mihomo and
// share links. Old spellings are understood. A field nobody has read becomes a warning: it is never dropped silently.
package importer

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/parewes/uniconnect-core/v2/uni/config"
)

// Result is what has been understood.
type Result struct {
	Servers  []config.Server
	Groups   []config.Group
	Warnings []string
	// Left says why a server is not among them, by its id.
	Left map[string]error
}

func (r *Result) warn(format string, a ...any) {
	r.Warnings = append(r.Warnings, fmt.Sprintf(format, a...))
}

// node is a JSON object that remembers which fields have been read.
type node struct {
	m    map[string]any
	used map[string]bool
	path string
	r    *Result
	subs []*node
}

func newNode(m map[string]any, path string, r *Result) *node {
	return &node{m: m, used: map[string]bool{}, path: path, r: r}
}

// find returns the first of the fields that is there. Names are compared like in Go's JSON: the case does not matter.
func (n *node) find(keys ...string) any {
	if n == nil {
		return nil
	}
	var out any
	for _, want := range keys {
		for k, v := range n.m {
			if k == want || strings.EqualFold(k, want) {
				n.used[k] = true
				if out == nil {
					out = v
				}
			}
		}
	}
	return out
}

// skip marks fields that mean nothing for a client or are the default anyway.
func (n *node) skip(keys ...string) { n.find(keys...) }

func plain(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

func (n *node) text(keys ...string) string { return plain(n.find(keys...)) }

func (n *node) whole(keys ...string) int {
	f, _ := strconv.ParseFloat(n.text(keys...), 64)
	return int(f)
}

func (n *node) port(keys ...string) uint16 {
	p := n.whole(keys...)
	if p < 0 || p > 65535 {
		return 0
	}
	return uint16(p)
}

func (n *node) yes(keys ...string) bool {
	switch n.text(keys...) {
	case "true", "1":
		return true
	}
	return false
}

// list takes an array, or a string with commas.
func (n *node) list(keys ...string) []string {
	switch x := n.find(keys...).(type) {
	case []any:
		var out []string
		for _, v := range x {
			if s := plain(v); s != "" {
				out = append(out, s)
			}
		}
		return out
	case nil:
		return nil
	default:
		var out []string
		for _, s := range strings.Split(plain(x), ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
}

// sub is an object inside; nil if it is not there. All methods work on nil.
func (n *node) sub(keys ...string) *node {
	m, _ := n.find(keys...).(map[string]any)
	if m == nil {
		return nil
	}
	path := n.path + "." + keys[0]
	for _, s := range n.subs {
		if s.path == path { // asked for again: what has been read stays read
			return s
		}
	}
	s := newNode(m, path, n.r)
	n.subs = append(n.subs, s)
	return s
}

// objects are the objects of an array.
func (n *node) objects(keys ...string) []*node {
	list, _ := n.find(keys...).([]any)
	var out []*node
	for i, v := range list {
		if m, ok := v.(map[string]any); ok {
			s := newNode(m, fmt.Sprintf("%s.%s[%d]", n.path, keys[0], i), n.r)
			n.subs = append(n.subs, s)
			out = append(out, s)
		}
	}
	return out
}

// headers returns the headers without Host, which goes separately. A value may be a list: the first is taken.
func (n *node) headers(keys ...string) (host string, headers map[string]string) {
	s := n.sub(keys...)
	if s == nil {
		return
	}
	for k := range s.m {
		v := s.text(k)
		if v == "" {
			if l := s.list(k); len(l) > 0 {
				v = l[0]
			}
		}
		if strings.EqualFold(k, "host") {
			host = v
		} else if v != "" {
			if headers == nil {
				headers = map[string]string{}
			}
			headers[k] = v
		}
	}
	return
}

// unread warns about the fields that were not read, here and below.
func (n *node) unread() {
	if n == nil {
		return
	}
	n.own()
	for _, s := range n.subs {
		s.unread()
	}
}

// own does it for this object alone.
func (n *node) own() {
	var left []string
	for k, v := range n.m {
		if n.used[k] || v == nil || v == "" || v == false {
			continue
		}
		left = append(left, k)
	}
	slices.Sort(left)
	for _, k := range left {
		n.used[k] = true // one warning is enough
		n.r.warn("%s.%s is not supported and has no effect", n.path, k)
	}
}

func first(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
