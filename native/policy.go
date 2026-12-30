package native

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/parewes/uniconnect-core/v2/uni/dns"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// asked is a connection (or a question to DNS) that waits for a decision. Finding out what is inside and whose it is takes
// time, so it happens only when a rule needs it, and once.
type asked struct {
	route.Conn
	from netip.AddrPort // the socket of the program; not valid: unknown
	pid  uint32

	// sniff reads the first bytes: kinds are what is looked for, nil: everything. nil func: there is nothing to read any more.
	sniff func(kinds []string) (protocol, domain string)
	// owner finds the program; nil: it has been looked for.
	owner func() (path string, pid uint32)
	// find asks for the addresses of the name; nil: it must not be asked now.
	find func(ctx context.Context) ([]netip.Addr, error)

	seen   *seen    // names of addresses, for a connection that does not say its own
	hints  []string // what it has said
	looked bool
}

func (x *asked) look(kinds []string) {
	if x.sniff == nil || x.Protocol != "" {
		return
	}
	protocol, domain := x.sniff(kinds)
	x.Protocol = protocol
	if domain != "" && x.Domain == "" {
		x.Domain = domain
	}
}

func (x *asked) program() string {
	if x.owner != nil {
		x.Path, x.pid = x.owner()
		x.owner = nil
	}
	return x.Path
}

func (x *asked) resolve(ctx context.Context) error {
	if x.find == nil || x.Domain == "" || x.IP.IsValid() || len(x.Resolved) > 0 {
		return nil
	}
	list, err := x.find(ctx)
	x.Resolved = list
	return err
}

// verdict is where a connection goes and why.
type verdict struct {
	route.Decision
	node *node // nil: it is blocked, or it is a question for our DNS
	dns  bool
	drop bool // blocked without an answer
}

// policy is the part of a config that decides. There are two: the rules of version 3, which have an order of their own, and
// the rules that UniConnect Desktop writes, one after another.
type policy interface {
	// decide never dials a server; it may ask DNS if a rule is about addresses and only the name is known.
	decide(ctx context.Context, s *state, x *asked) verdict
	// answer answers a question to DNS and says who has been asked.
	answer(ctx context.Context, s *state, q *mdns.Msg, x *asked) (r *mdns.Msg, by string, err error)
	// addresses finds a name for the connection x, which goes by d: a program may have a DNS server of its own.
	addresses(ctx context.Context, s *state, x *asked, name string, d route.Decision) ([]netip.Addr, error)
	// hijacks says whether questions to DNS on the port 53 are answered by us.
	hijacks() bool
	// roots are the servers and groups that the rules lead to.
	roots() []string
	// remote says whether a server gets the name of the site instead of its address.
	remote(route string) bool
	explain(s *state, x route.Conn) Explanation
}

// ---------- version 3 ----------

type tablePolicy struct {
	table *route.Table
	f     *format
	names map[string]bool // routes whose servers find the names themselves
	all   bool
}

func newTablePolicy(f *format, table *route.Table) *tablePolicy {
	p := &tablePolicy{table: table, f: f, names: map[string]bool{}}
	for _, r := range f.RemoteDNS {
		if r == "*" {
			p.all = true
		}
		p.names[r] = true
	}
	return p
}

func (p *tablePolicy) hijacks() bool { return true }

func (p *tablePolicy) remote(name string) bool {
	return name != route.Direct && (p.all || p.names[name])
}

func (p *tablePolicy) roots() []string {
	out := []string{p.f.Default, p.f.LAN}
	for _, x := range p.f.Services {
		out = append(out, x.Route)
	}
	for _, r := range p.f.Rules {
		out = append(out, r.Route)
	}
	return out
}

func (p *tablePolicy) decide(ctx context.Context, s *state, x *asked) verdict {
	x.look(nil)
	x.Source = x.from.Addr()
	if p.table.NeedsApps() {
		x.program()
	}
	d := p.table.Decide(x.Conn)
	if p.table.NeedsAddress(x.Conn, d) && x.resolve(ctx) == nil {
		d = p.table.Decide(x.Conn)
	}
	if d.Route == route.Block {
		return verdict{Decision: d}
	}
	return verdict{Decision: d, node: s.nodes[d.Route]} // the table knows only routes that are there
}

func (p *tablePolicy) answer(ctx context.Context, s *state, q *mdns.Msg, x *asked) (*mdns.Msg, string, error) {
	if p.table.NeedsApps() {
		x.program()
	}
	d := p.table.Decide(route.Conn{Domain: x.Domain, Path: x.Path, Inbound: x.Inbound, Source: x.from.Addr()})
	profile, via := s.resolver.Plan(x.Domain, d)
	r, err := s.resolver.Exchange(ctx, q, d)
	if via != "" {
		profile += " via " + via
	}
	return r, profile + ", " + d.String(), err
}

func (p *tablePolicy) addresses(ctx context.Context, s *state, _ *asked, name string, d route.Decision) ([]netip.Addr, error) {
	return both(func(typ uint16) (*mdns.Msg, error) { return s.resolver.Exchange(ctx, question(name, typ), d) })
}

func (p *tablePolicy) explain(s *state, c route.Conn) Explanation {
	x := Explanation{Decision: p.table.Explain(c)}
	if c.Domain != "" {
		x.DNSProfile, x.DNSRoute = s.resolver.Plan(c.Domain, p.table.Decide(route.Conn{Domain: c.Domain, Path: c.Path, Inbound: c.Inbound, Source: c.Source}))
	}
	return x
}

// ---------- rules in their order ----------

// condition is what a rule asks of a connection. All of the kinds that are there have to fit; of one kind, one is enough.
type condition struct {
	inbound, network, protocol []string
	ports                      [][2]uint16
	to                         *route.Matcher // sites, addresses and lists together
	names                      []string       // of programs, lower case
	paths                      []string
	patterns                   []*program
	mode                       string
	types                      []uint16 // of a question to DNS
	invert                     bool

	all, any []*condition // a rule made of others
}

type step struct {
	condition
	action   string // route, reject, drop, hijack, sniff, resolve; in DNS: route, reject, rcode
	to       string // a server or a group; in DNS a profile
	sniffers []string
	strategy string // resolve
	rcode    int
	title    string // for people
}

type orderedPolicy struct {
	rules    []step
	final    string
	dns      []step
	dnsFinal string
	hosts    map[string]map[string][]netip.Addr // of a DNS server that is a list
	mode     func() string
	names    bool // servers get the names of the sites
	dnsApps  bool // some rule about DNS wants to know the program
	hijack   bool
	find     bool // look for the program even if no rule needs it
	strategy string
}

func (p *orderedPolicy) hijacks() bool           { return p.hijack }
func (p *orderedPolicy) remote(name string) bool { return p.names && name != route.Direct }

func (p *orderedPolicy) roots() []string {
	out := []string{p.final}
	for _, r := range p.rules {
		if r.action == "route" {
			out = append(out, r.to)
		}
	}
	return out
}

// fits says whether the condition is right for x, and what of it has matched.
func (c *condition) fits(x *asked, mode string, typ uint16) (by string, ok bool) {
	by, ok = c.match(x, mode, typ)
	if c.invert {
		return "not " + by, !ok
	}
	return by, ok
}

func (c *condition) match(x *asked, mode string, typ uint16) (by string, ok bool) {
	var parts []string
	note := func(s string) { parts = append(parts, s) }
	// from the cheapest to the most expensive: the program is looked for last
	if c.mode != "" {
		if !strings.EqualFold(c.mode, mode) {
			return "", false
		}
		note("mode " + c.mode)
	}
	if len(c.inbound) > 0 {
		if !slices.Contains(c.inbound, x.Inbound) {
			return "", false
		}
		note("inbound " + x.Inbound)
	}
	if len(c.network) > 0 {
		if !slices.Contains(c.network, x.Network) {
			return "", false
		}
		note(x.Network)
	}
	if len(c.types) > 0 {
		if !slices.Contains(c.types, typ) {
			return "", false
		}
		note(mdns.TypeToString[typ])
	}
	if len(c.ports) > 0 {
		if !slices.ContainsFunc(c.ports, func(p [2]uint16) bool { return p[0] <= x.Port && x.Port <= p[1] }) {
			return "", false
		}
		note("port " + itoa(int(x.Port)))
	}
	if len(c.protocol) > 0 {
		if !slices.Contains(c.protocol, x.Protocol) {
			return "", false
		}
		note(x.Protocol)
	}
	if c.to != nil {
		entry, ok := c.to.Match(route.Host(x.Domain), x.IP, x.Resolved)
		if !ok {
			entry, ok = c.hint(x)
		}
		if !ok {
			return "", false
		}
		note(entry)
	}
	if len(c.names)+len(c.paths)+len(c.patterns) > 0 {
		path := x.program()
		if path == "" || !c.program(path) {
			return "", false
		}
		note(path[strings.LastIndexAny(path, `/\`)+1:])
	}
	for _, sub := range c.all {
		by, ok := sub.fits(x, mode, typ)
		if !ok {
			return "", false
		}
		note(by)
	}
	if len(c.any) > 0 {
		found := false
		for _, sub := range c.any {
			if by, ok := sub.fits(x, mode, typ); ok {
				found = true
				note(by)
				break
			}
		}
		if !found {
			return "", false
		}
	}
	return strings.Join(parts, ", "), true
}

func (c *condition) program(path string) bool {
	low := strings.ToLower(path)
	name := low[strings.LastIndexAny(low, `/\`)+1:]
	return slices.Contains(c.names, name) || slices.Contains(c.paths, low) ||
		slices.ContainsFunc(c.patterns, func(p *program) bool { return p.match(path) })
}

func (c *condition) needsProgram() bool {
	return len(c.names)+len(c.paths)+len(c.patterns) > 0 || slices.ContainsFunc(c.all, (*condition).needsProgram) || slices.ContainsFunc(c.any, (*condition).needsProgram)
}

func (p *orderedPolicy) decide(ctx context.Context, s *state, x *asked) verdict {
	mode := p.mode()
	x.seen = s.seen
	for i := range p.rules {
		r := &p.rules[i]
		by, ok := r.fits(x, mode, 0)
		if !ok {
			continue
		}
		d := route.Decision{Level: "rule", Rule: r.title, By: by}
		switch r.action {
		case "sniff":
			x.look(r.sniffers)
		case "resolve":
			_ = x.resolve(ctx) // a name without an address: rules about addresses do not match, that is all
			switch r.strategy {
			case dns.Only4:
				x.Resolved = slices.DeleteFunc(x.Resolved, func(a netip.Addr) bool { return !a.Is4() })
			case dns.Only6:
				x.Resolved = slices.DeleteFunc(x.Resolved, func(a netip.Addr) bool { return a.Is4() })
			}
		case "hijack":
			d.Route = "dns"
			return verdict{Decision: d, dns: true}
		case "reject", "drop":
			d.Route = route.Block
			return verdict{Decision: d, drop: r.action == "drop"}
		default:
			d.Route = r.to
			return p.go_(s, x, d)
		}
	}
	return p.go_(s, x, route.Decision{Route: p.final, Level: route.LevelDefault})
}

func (p *orderedPolicy) go_(s *state, x *asked, d route.Decision) verdict {
	if p.find {
		x.program() // for the list of connections
	}
	if d.Route == route.Block {
		return verdict{Decision: d}
	}
	return verdict{Decision: d, node: s.nodes[d.Route]}
}

// server finds who answers a question: a profile, or a code instead of an answer.
func (p *orderedPolicy) server(x *asked, typ uint16) (r *step, by string) {
	mode := p.mode()
	for i := range p.dns {
		if by, ok := p.dns[i].fits(x, mode, typ); ok {
			return &p.dns[i], by
		}
	}
	return &step{action: "route", to: p.dnsFinal}, "default"
}

func (p *orderedPolicy) answer(ctx context.Context, s *state, q *mdns.Msg, x *asked) (*mdns.Msg, string, error) {
	typ := q.Question[0].Qtype
	r, by := p.server(x, typ)
	switch r.action {
	case "reject":
		return (&mdns.Msg{}).SetRcode(q, mdns.RcodeRefused), "refused, " + by, nil
	case "rcode":
		out := (&mdns.Msg{}).SetRcode(q, r.rcode)
		out.RecursionAvailable = true
		return out, mdns.RcodeToString[r.rcode] + ", " + by, nil
	}
	if list, ok := p.hosts[r.to]; ok {
		return hostsAnswer(q, list[route.Host(x.Domain)]), r.to + ", " + by, nil
	}
	// The strategy of the config: a kind of addresses that nobody wants is not asked for.
	if p.strategy == dns.Only4 && typ == mdns.TypeAAAA || p.strategy == dns.Only6 && typ == mdns.TypeA {
		out := (&mdns.Msg{}).SetReply(q)
		out.RecursionAvailable = true
		return out, "no " + mdns.TypeToString[typ], nil
	}
	out, err := s.resolver.Ask(ctx, q, r.to)
	return out, r.to + ", " + by, err
}

func hostsAnswer(q *mdns.Msg, list []netip.Addr) *mdns.Msg {
	r := (&mdns.Msg{}).SetReply(q)
	r.RecursionAvailable = true
	for _, a := range list {
		h := mdns.RR_Header{Name: q.Question[0].Name, Rrtype: q.Question[0].Qtype, Class: mdns.ClassINET, Ttl: 60}
		switch {
		case h.Rrtype == mdns.TypeA && a.Is4():
			r.Answer = append(r.Answer, &mdns.A{Hdr: h, A: a.AsSlice()})
		case h.Rrtype == mdns.TypeAAAA && a.Is6():
			r.Answer = append(r.Answer, &mdns.AAAA{Hdr: h, AAAA: a.AsSlice()})
		}
	}
	return r
}

func (p *orderedPolicy) addresses(ctx context.Context, s *state, x *asked, name string, _ route.Decision) ([]netip.Addr, error) {
	if p.dnsApps {
		x.program() // once: the two questions go at the same time
	}
	who := route.Conn{Domain: name, Path: x.Path, Inbound: x.Inbound}
	list, err := both(func(typ uint16) (*mdns.Msg, error) {
		r, _, err := p.answer(ctx, s, question(name, typ), &asked{Conn: who, from: x.from})
		return r, err
	})
	if p.strategy == dns.Prefer6 {
		slices.SortStableFunc(list, func(a, b netip.Addr) int { return b.BitLen() - a.BitLen() })
	}
	return list, err
}

func (p *orderedPolicy) explain(s *state, c route.Conn) Explanation {
	x := &asked{Conn: c}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	v := p.decide(ctx, s, x)
	out := Explanation{Decision: v.Decision}
	if c.Domain != "" {
		r, _ := p.server(&asked{Conn: route.Conn{Domain: c.Domain, Path: c.Path, Inbound: c.Inbound}}, mdns.TypeA)
		switch r.action {
		case "route":
			out.DNSProfile = r.to
			if q := s.f.profile(r.to); q != nil {
				out.DNSRoute = q.Via
			}
		default:
			out.DNSProfile = route.Block
		}
	}
	return out
}
