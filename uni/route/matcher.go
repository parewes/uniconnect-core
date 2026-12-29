package route

import "net/netip"

// Matcher is a list of sites and addresses on its own, for those who keep an order of rules themselves.
type Matcher struct{ a addresses }

// Add takes an entry in any spelling that rules have, see addresses.add.
func (m *Matcher) Add(entry string, sets Sets) error { return m.a.add(entry, sets) }

// AddSet takes a list that may have both names and addresses.
func (m *Matcher) AddSet(name string, s Set) {
	m.a.domainSets = append(m.a.domainSets, named[Set]{s, name})
	m.a.ipSets = append(m.a.ipSets, named[Set]{s, name})
}

func (m *Matcher) Empty() bool { return m.a.empty() }

// HasIP says whether an address could match.
func (m *Matcher) HasIP() bool { return m.a.hasIP() }

// Match returns the entry that fits the name or one of the addresses.
func (m *Matcher) Match(domain string, ip netip.Addr, resolved []netip.Addr) (by string, ok bool) {
	_, exact, by := m.a.match(&Conn{Domain: domain, IP: ip, Resolved: resolved})
	return by, exact > 0
}
