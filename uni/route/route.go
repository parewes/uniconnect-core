// Package route decides where a connection goes and says why.
//
// The order is always the same, whatever the order in the config:
//
//  1. an explicit priority;
//  2. a rule about a certain domain or address;
//  3. a rule about a program;
//  4. a service (Claude, Steam, …): its sites, addresses and programs together;
//  5. a general rule (ports, protocols, computers behind a router);
//  6. the default.
//
// On one level the more exact one wins: a full name over a domain, a long domain over a short one, a long prefix over a
// short one, a rule with more conditions over one with fewer; then the one that comes first. The local network stays
// local unless a rule names its addresses or has a priority.
package route

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Routes that are always there. Anything else is the name of a server or a group.
const (
	Direct = "direct"
	Block  = "block"
)

// Service is a group of sites, addresses and programs that belong together. One with an id from the catalog has all of the
// catalog in it, what is written here is added.
type Service struct {
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	Match List   `json:"match,omitempty"` // domains and addresses, see addresses.add
	Apps  List   `json:"apps,omitempty"`
	Route string `json:"route,omitempty"` // empty: the service is only a name for rules
	DNS   string `json:"dns,omitempty"`   // the DNS profile; empty: that of the default
}

// Rule matches if all of its conditions do; a condition matches if one of its values does. Domains and addresses are one
// condition.
type Rule struct {
	Name     string `json:"name,omitempty"`
	Domain   List   `json:"domain,omitempty"`
	IP       List   `json:"ip,omitempty"`
	App      List   `json:"app,omitempty"`  // names of files: "game.exe"
	Path     List   `json:"path,omitempty"` // full paths, or folders with a slash at the end
	Service  List   `json:"service,omitempty"`
	Port     List   `json:"port,omitempty"`     // 443, "1000-2000"
	Network  List   `json:"network,omitempty"`  // tcp, udp
	Protocol List   `json:"protocol,omitempty"` // what is inside: tls, http, quic, bittorrent, …
	Inbound  List   `json:"inbound,omitempty"`
	Source   List   `json:"source,omitempty"` // who has opened it: addresses and prefixes of the computers behind a router
	Route    string `json:"route"`
	DNS      string `json:"dns,omitempty"`
	Priority int    `json:"priority,omitempty"`
}

type Config struct {
	Services []Service `json:"services,omitempty"`
	Rules    []Rule    `json:"rules,omitempty"`
	Default  string    `json:"default"`
	// LAN is where the local network goes; empty: direct.
	LAN string `json:"lan,omitempty"`
}

// Conn is what is known about a connection. For a DNS query it is only the name and perhaps the program.
type Conn struct {
	Network  string // tcp | udp
	Protocol string
	Inbound  string
	Domain   string
	IP       netip.Addr
	Port     uint16
	Path     string       // of the program
	Source   netip.Addr   // of the computer that has opened it
	Resolved []netip.Addr // addresses of Domain, if they had to be found
}

// The levels, the most important first.
const (
	LevelPriority = "priority"
	LevelLAN      = "lan"
	LevelAddress  = "address"
	LevelApp      = "app"
	LevelService  = "service"
	LevelGeneral  = "general"
	LevelDefault  = "default"
)

var levels = map[string]int{LevelAddress: 4, LevelApp: 3, LevelService: 2, LevelGeneral: 1, LevelDefault: 0}

// Decision is a route and the reason for it.
type Decision struct {
	Route  string   `json:"route"`
	DNS    string   `json:"dns,omitempty"` // the DNS profile, if the rule or the service has one
	Level  string   `json:"level"`
	Rule   string   `json:"rule,omitempty"`   // the name of the rule or the service
	By     string   `json:"by,omitempty"`     // what has matched, as it is written in the config
	Passed []string `json:"passed,omitempty"` // what has matched too but matters less; only from Explain

	score score
}

// String is the reason in one line.
func (d Decision) String() string {
	s := d.Level
	if d.Rule != "" {
		s += " " + strconv.Quote(d.Rule)
	}
	if d.By != "" {
		s += " (" + d.By + ")"
	}
	return s
}

// score orders the candidates; every field is compared only if the ones before it are equal.
type score struct{ priority, level, kind, exact, conditions, narrow, order int }

func (a score) compare(b score) int {
	return cmp.Or(cmp.Compare(a.priority, b.priority), cmp.Compare(a.level, b.level), cmp.Compare(a.kind, b.kind), cmp.Compare(a.exact, b.exact),
		cmp.Compare(a.conditions, b.conditions), cmp.Compare(a.narrow, b.narrow), cmp.Compare(a.order, b.order))
}

type service struct {
	Service
	addr   addresses
	apps   apps
	narrow int // 0 for a collection of other services ("all neural networks")
}

type rule struct {
	Rule
	name     string
	addr     addresses
	apps     apps
	services []*service
	ports    [][2]uint16
	source   []netip.Prefix
	order    int
}

// Table is a compiled config. It does not change, so it can be used from anywhere at once.
type Table struct {
	cfg      Config
	services []*service
	rules    []*rule
	bestIP   *score // the best an address alone could bring; nil: no rule has addresses
	apps     bool
}

// New compiles the config. known says whether there is such a server or group. The warnings are about lists that are not
// there: the rest of a rule works without them.
func New(cfg Config, catalog Catalog, sets Sets, known func(route string) bool) (t *Table, warnings []string, err error) {
	t = &Table{cfg: cfg}
	if t.cfg.LAN == "" {
		t.cfg.LAN = Direct
	}
	target := func(who, name string) error {
		if name == Direct || name == Block || known != nil && known(name) {
			return nil
		}
		return fmt.Errorf("%s: there is no server or group %q", who, name)
	}
	if err = target("default", t.cfg.Default); err != nil {
		return nil, nil, err
	}
	if err = target("lan", t.cfg.LAN); err != nil {
		return nil, nil, err
	}
	fill := func(who string, a *addresses, lists ...List) error {
		for _, l := range lists {
			for _, e := range l {
				switch err := a.add(e, sets); {
				case errors.Is(err, ErrNoSet):
					warnings = append(warnings, who+": "+err.Error())
				case err != nil:
					return fmt.Errorf("%s: %w", who, err)
				}
			}
		}
		return nil
	}
	byID := map[string]*service{}
	for i, s := range cfg.Services {
		if s.ID == "" {
			return nil, nil, fmt.Errorf("service %d has no id", i+1)
		}
		if byID[s.ID] != nil {
			return nil, nil, fmt.Errorf("service %q is there twice", s.ID)
		}
		x, err := t.service(s, catalog, fill)
		if err != nil {
			return nil, nil, err
		}
		if s.Route != "" {
			if err := target("service "+s.ID, s.Route); err != nil {
				return nil, nil, err
			}
		}
		byID[s.ID] = x
		t.services = append(t.services, x)
	}
	for i, r := range cfg.Rules {
		x := &rule{Rule: r, name: r.Name, order: -i}
		if x.name == "" {
			x.name = "rule " + strconv.Itoa(i+1)
		}
		if err := target(x.name, r.Route); err != nil {
			return nil, nil, err
		}
		if err := fill(x.name, &x.addr, r.Domain, r.IP); err != nil {
			return nil, nil, err
		}
		for _, a := range r.App {
			x.apps.addName(a)
		}
		for _, p := range r.Path {
			x.apps.addPath(p)
		}
		for _, id := range r.Service {
			s := byID[id]
			if s == nil { // of the catalog, without a route of its own
				if s, err = t.service(Service{ID: id}, catalog, fill); err != nil {
					return nil, nil, fmt.Errorf("%s: %w", x.name, err)
				}
				byID[id] = s
			}
			x.services = append(x.services, s)
		}
		for _, p := range r.Port {
			from, to, ok := strings.Cut(p, "-")
			if !ok {
				to = from
			}
			a, err1 := strconv.ParseUint(strings.TrimSpace(from), 10, 16)
			b, err2 := strconv.ParseUint(strings.TrimSpace(to), 10, 16)
			if errors.Join(err1, err2) != nil || a > b {
				return nil, nil, fmt.Errorf("%s: bad port %q", x.name, p)
			}
			x.ports = append(x.ports, [2]uint16{uint16(a), uint16(b)})
		}
		for _, n := range r.Network {
			if n != "tcp" && n != "udp" {
				return nil, nil, fmt.Errorf("%s: the network is tcp or udp, not %q", x.name, n)
			}
		}
		for _, s := range r.Source {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				a, err := netip.ParseAddr(s)
				if err != nil {
					return nil, nil, fmt.Errorf("%s: source is an address or a prefix, not %q", x.name, s)
				}
				a = a.Unmap()
				p = netip.PrefixFrom(a, a.BitLen())
			}
			x.source = append(x.source, p.Masked())
		}
		if len(r.Domain)+len(r.IP)+len(r.App)+len(r.Path)+len(r.Service)+len(r.Port)+len(r.Network)+len(r.Protocol)+len(r.Inbound)+len(r.Source) == 0 {
			return nil, nil, fmt.Errorf("%s has no conditions: use \"default\" for everything else", x.name)
		}
		t.rules = append(t.rules, x)
	}
	t.prepare()
	return t, warnings, nil
}

func (t *Table) service(s Service, catalog Catalog, fill func(string, *addresses, ...List) error) (*service, error) {
	x := &service{Service: s, narrow: 1}
	if strings.HasSuffix(s.ID, "-all") {
		x.narrow = 0
	}
	k, ok := catalog[s.ID]
	if !ok && len(s.Match)+len(s.Apps) == 0 {
		return nil, fmt.Errorf("service %q is not in the catalog and has nothing of its own", s.ID)
	}
	if x.Name == "" {
		x.Name = cmp.Or(k.Name, s.ID)
	}
	if err := fill("service "+s.ID, &x.addr, s.Match, k.Match); err != nil {
		return nil, err
	}
	for _, a := range slices.Concat(s.Apps, k.Apps) {
		if strings.ContainsAny(a, `/\`) {
			x.apps.addPath(a)
		} else {
			x.apps.addName(a)
		}
	}
	return x, nil
}

func (t *Table) prepare() {
	better := func(s score) {
		if t.bestIP == nil || s.compare(*t.bestIP) > 0 {
			t.bestIP = &s
		}
	}
	const most = 1000
	for _, r := range t.rules {
		t.apps = t.apps || !r.apps.empty()
		if r.addr.hasIP() {
			better(score{priority: r.Priority, level: levels[LevelAddress], kind: 1, exact: most, conditions: most})
		}
		for _, s := range r.services {
			t.apps = t.apps || !s.apps.empty()
			if s.addr.hasIP() {
				better(score{priority: r.Priority, level: levels[r.level()], kind: 1, exact: most, conditions: most})
			}
		}
	}
	for _, s := range t.services {
		if s.Route == "" {
			continue
		}
		t.apps = t.apps || !s.apps.empty()
		if s.addr.hasIP() {
			better(score{level: levels[LevelService], kind: 1, exact: most, conditions: most})
		}
	}
}

// NeedsApps says whether anything depends on the program: finding it costs time.
func (t *Table) NeedsApps() bool { return t.apps }

// NeedsAddress says whether the addresses of the name could change the decision.
func (t *Table) NeedsAddress(c Conn, d Decision) bool {
	return c.Domain != "" && !c.IP.IsValid() && len(c.Resolved) == 0 && t.bestIP != nil && d.score.compare(*t.bestIP) < 0
}

func (r *rule) level() string {
	switch {
	case !r.addr.empty():
		return LevelAddress
	case !r.apps.empty():
		return LevelApp
	case len(r.services) > 0:
		return LevelService
	}
	return LevelGeneral
}

// address looks at everything known about the destination. kind: 2 for the name, 1 for the address.
func (a *addresses) match(c *Conn) (kind, exact int, by string) {
	if exact, by = a.domain(c.Domain); exact > 0 {
		return 2, exact, by
	}
	if exact, by = a.ip(c.IP); exact > 0 {
		return 1, exact, by
	}
	for _, ip := range c.Resolved {
		if e, b := a.ip(ip); e > exact {
			kind, exact, by = 1, e, b
		}
	}
	return
}

func (s *service) match(c *Conn) (kind, exact int, by string) {
	if exact, by = s.apps.match(c.Path); exact > 0 { // a program of a service belongs to it with everything it opens
		return 3, exact, by
	}
	return s.addr.match(c)
}

func (r *rule) match(c *Conn) (d Decision, ok bool) {
	x := score{priority: r.Priority, order: r.order, narrow: 1}
	var by []string
	if len(r.Network) > 0 {
		if !slices.Contains(r.Network, c.Network) {
			return
		}
		x.conditions++
		by = append(by, c.Network)
	}
	if len(r.ports) > 0 {
		if c.Port == 0 || !slices.ContainsFunc(r.ports, func(p [2]uint16) bool { return p[0] <= c.Port && c.Port <= p[1] }) {
			return
		}
		x.conditions++
		by = append(by, "port "+strconv.Itoa(int(c.Port)))
	}
	if len(r.Protocol) > 0 {
		if !slices.Contains(r.Protocol, c.Protocol) {
			return
		}
		x.conditions++
		by = append(by, c.Protocol)
	}
	if len(r.Inbound) > 0 {
		if !slices.Contains(r.Inbound, c.Inbound) {
			return
		}
		x.conditions++
		by = append(by, "inbound "+c.Inbound)
	}
	if len(r.source) > 0 {
		if !slices.ContainsFunc(r.source, func(p netip.Prefix) bool { return p.Contains(c.Source) }) {
			return
		}
		x.conditions++
		by = append(by, "from "+c.Source.String())
	}
	dns := r.DNS
	// from the least to the most important: the last one says how exact the rule is
	if len(r.Service) > 0 {
		var best score
		var name string
		for _, s := range r.services {
			if kind, exact, b := s.match(c); exact > 0 {
				if y := (score{kind: kind, exact: exact, narrow: s.narrow}); name == "" || y.compare(best) > 0 {
					best, name = y, s.ID+": "+b
					if r.DNS == "" {
						dns = s.DNS
					}
				}
			}
		}
		if name == "" {
			return
		}
		x.conditions++
		x.kind, x.exact, x.narrow = best.kind, best.exact, best.narrow
		by = append(by, name)
	}
	if len(r.App)+len(r.Path) > 0 {
		exact, b := r.apps.match(c.Path)
		if exact == 0 {
			return
		}
		x.conditions++
		x.kind, x.exact, x.narrow = 1, exact, 1
		by = append(by, b)
	}
	if len(r.Domain)+len(r.IP) > 0 {
		kind, exact, b := r.addr.match(c)
		if exact == 0 {
			return
		}
		x.conditions++
		x.kind, x.exact, x.narrow = kind, exact, 1
		by = append(by, b)
	}
	level := r.level()
	x.level = levels[level]
	if r.Priority != 0 {
		level = LevelPriority
	}
	return Decision{Route: r.Route, DNS: dns, Level: level, Rule: r.name, By: strings.Join(by, ", "), score: x}, true
}

func (t *Table) candidates(c *Conn, found func(Decision)) {
	for _, r := range t.rules {
		if d, ok := r.match(c); ok {
			found(d)
		}
	}
	for i, s := range t.services {
		if s.Route == "" {
			continue
		}
		if kind, exact, by := s.match(c); exact > 0 {
			found(Decision{Route: s.Route, DNS: s.DNS, Level: LevelService, Rule: s.ID, By: by,
				score: score{level: levels[LevelService], kind: kind, exact: exact, narrow: s.narrow, order: -i}})
		}
	}
}

// local says that the connection stays in the local network whatever the rules about names and programs say.
func (t *Table) local(c *Conn, best Decision) bool {
	private := c.IP.IsValid() && Private(c.IP)
	if !c.IP.IsValid() && len(c.Resolved) > 0 {
		private = !slices.ContainsFunc(c.Resolved, func(a netip.Addr) bool { return !Private(a) })
	}
	byAddress := best.score.level == levels[LevelAddress] && best.score.kind == 1
	return private && best.score.priority <= 0 && !byAddress
}

func (t *Table) normal(c Conn) Conn {
	c.Domain = Host(c.Domain)
	if c.IP.IsValid() {
		c.IP = c.IP.Unmap()
	}
	c.Source = c.Source.Unmap()
	return c
}

// Decide returns the route.
func (t *Table) Decide(c Conn) Decision {
	c = t.normal(c)
	best := Decision{Route: t.cfg.Default, Level: LevelDefault, score: score{priority: math.MinInt}} // even a negative priority is better
	t.candidates(&c, func(d Decision) {
		if d.score.compare(best.score) > 0 {
			best = d
		}
	})
	if t.local(&c, best) {
		return Decision{Route: t.cfg.LAN, Level: LevelLAN, By: "the local network", score: best.score}
	}
	return best
}

// Explain is Decide that also lists what else would have matched.
func (t *Table) Explain(c Conn) Decision {
	best := t.Decide(c)
	c = t.normal(c)
	var all []Decision
	t.candidates(&c, func(d Decision) { all = append(all, d) })
	slices.SortStableFunc(all, func(a, b Decision) int { return b.score.compare(a.score) })
	for _, d := range all {
		if d.score != best.score || d.Rule != best.Rule || best.Level == LevelLAN {
			best.Passed = append(best.Passed, d.String()+" → "+d.Route)
		}
	}
	if best.Level != LevelDefault {
		best.Passed = append(best.Passed, "default → "+t.cfg.Default)
	}
	return best
}
