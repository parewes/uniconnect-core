package native

import (
	"net/netip"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// Not every connection says what site it is for: games, calls and programs with their own protocol only have an address. But the
// address has come from an answer of our DNS, and the question had the name. "reverse_mapping" of the DNS section turns this on.

const (
	seenMost  = 8192            // addresses
	seenNames = 8               // of one address; more is a big CDN, where a name says nothing
	seenExtra = 5 * time.Minute // programs use an address longer than its TTL
	seenLeast = time.Minute
)

type seenName struct {
	name  string
	until time.Time
}

type seen struct {
	mu sync.Mutex
	by map[netip.Addr][]seenName
}

// put remembers the addresses of an answer. The name is the one that was asked for: what CNAMEs lead to is of no interest to rules.
func (n *seen) put(q, r *mdns.Msg, now time.Time) {
	if n == nil || r == nil || r.Rcode != mdns.RcodeSuccess || len(q.Question) != 1 {
		return
	}
	name := route.Host(q.Question[0].Name)
	if name == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, rr := range r.Answer {
		var ip netip.Addr
		switch x := rr.(type) {
		case *mdns.A:
			ip, _ = netip.AddrFromSlice(x.A)
		case *mdns.AAAA:
			ip, _ = netip.AddrFromSlice(x.AAAA)
		}
		if ip = ip.Unmap(); !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() {
			continue
		}
		until := now.Add(max(seenLeast, time.Duration(rr.Header().Ttl)*time.Second) + seenExtra)
		if n.by == nil {
			n.by = map[netip.Addr][]seenName{}
		}
		if _, ok := n.by[ip]; !ok && len(n.by) >= seenMost {
			n.clean(now)
		}
		list, found := n.by[ip], false
		live := list[:0]
		for _, x := range list {
			if x.name == name {
				x.until, found = until, true
			}
			if x.until.After(now) {
				live = append(live, x)
			}
		}
		if !found && len(live) <= seenNames {
			live = append(live, seenName{name, until})
		}
		n.by[ip] = live
	}
}

// clean makes room: what is over goes first, then whatever comes.
func (n *seen) clean(now time.Time) {
	for ip, list := range n.by {
		if len(list) == 0 || !list[len(list)-1].until.After(now) {
			delete(n.by, ip)
		}
	}
	for ip := range n.by {
		if len(n.by) < seenMost*3/4 {
			return
		}
		delete(n.by, ip)
	}
}

// names are the names that have led to an address. nil: none, or so many that they mean nothing.
func (n *seen) names(ip netip.Addr, now time.Time) (out []string) {
	if n == nil || !ip.IsValid() {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, x := range n.by[ip.Unmap()] {
		if x.until.After(now) {
			out = append(out, x.name)
		}
	}
	if len(out) > seenNames {
		return nil
	}
	return out
}

// hint says whether the condition is right for every name that has led to the address: when sites share an address, a rule for one of
// them must not take the others along.
func (c *condition) hint(x *asked) (by string, ok bool) {
	if x.Domain != "" || x.seen == nil || !x.IP.IsValid() {
		return "", false
	}
	if !x.looked {
		x.hints, x.looked = x.seen.names(x.IP, time.Now()), true
	}
	for _, name := range x.hints {
		entry, fits := c.to.Match(name, netip.Addr{}, nil)
		if !fits {
			return "", false
		}
		by = entry + " (DNS: " + name + ")"
	}
	return by, by != ""
}
