package native

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/config"
	"github.com/parewes/uniconnect-core/v2/uni/dns"
	enginegroup "github.com/parewes/uniconnect-core/v2/uni/group"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// state is a config in force. It does not change: a new config is a new state, which takes over the servers and groups that
// are the same in both. Only what a group has chosen is changed in place.
type state struct {
	f        *format
	nodes    map[string]*node // "direct" too
	policy   policy
	resolver *dns.Resolver
	adaptive *selection // nil: nothing is got through without a server
	again    []*node    // groups of the state before that stay
	seen     *seen      // nil: rules about sites do not look at the answers of DNS
}

// build makes the state of a config. Nothing is dialed. old may be nil.
func (c *Core) build(f *format, old *state) (*state, error) {
	s := &state{f: f, nodes: map[string]*node{route.Direct: c.direct}}
	b := &builder{c: c, s: s, old: old, servers: map[string]*config.Server{}, groups: map[string]*config.Group{}, left: f.left}
	if b.left == nil {
		b.left = map[string]error{}
	}
	for i := range f.servers {
		b.servers[f.servers[i].ID] = &f.servers[i]
	}
	for i := range f.Groups {
		b.groups[f.Groups[i].ID] = &f.Groups[i]
	}
	fail := func(err error) (*state, error) {
		for _, n := range b.made {
			n.close()
		}
		if s.resolver != nil {
			_ = s.resolver.Close()
		}
		return nil, err
	}
	for i := range f.servers { // in the order of the config, so that the same mistake is always the first
		if _, err := b.get(f.servers[i].ID, nil); err != nil && !f.lenient {
			return fail(err)
		}
	}
	for i := range f.Groups {
		if _, err := b.get(f.Groups[i].ID, nil); err != nil && !f.lenient {
			return fail(err)
		}
	}
	f.left = b.left
	known := func(name string) bool { return s.nodes[name] != nil }
	var catalog route.Catalog
	var sets route.Sets
	if f.ordered != nil {
		var err error
		if s.policy, err = f.ordered.compile(f, &c.files, b.alive, c.modeNow); err != nil {
			return fail(err)
		}
		if f.ordered.d.ReverseLookup {
			s.seen = &c.seen
		}
	} else {
		lists := [][]route.Known{route.Builtin()}
		if f.Catalog != "" {
			raw, err := os.ReadFile(f.Catalog)
			if err != nil {
				return fail(err)
			}
			newer, err := route.ParseCatalog(raw)
			if err != nil {
				return fail(err)
			}
			lists = append(lists, newer)
		}
		if f.Sets != "" {
			sets = openSets(f.Sets)
		}
		catalog = route.NewCatalog(lists...)
		table, warnings, err := route.New(f.Config, catalog, sets, known)
		if err != nil {
			return fail(err)
		}
		f.warnings = append(f.warnings, warnings...)
		s.policy = newTablePolicy(f, table)
	}
	for _, p := range f.DNS.Profiles {
		if err := b.alive(p.Via); p.Via != "" && err != nil {
			return fail(fmt.Errorf("dns: %s: %w", p.ID, err))
		}
	}
	var err error
	if s.resolver, err = dns.New(f.DNS, dns.Env{Dial: s.dialer, System: c.system.exchange}, known); err != nil {
		return fail(err)
	}
	check := func(who, profile string) error {
		if profile == "" {
			return nil
		}
		if err := s.resolver.Check(profile); err != nil {
			return fmt.Errorf("%s: %w", who, err)
		}
		return nil
	}
	for _, x := range f.Services {
		if err := check("service "+x.ID, x.DNS); err != nil {
			return fail(err)
		}
	}
	for i, r := range f.Rules {
		if err := check(fmt.Sprintf("rule %d", i+1), r.DNS); err != nil {
			return fail(err)
		}
		if len(r.App)+len(r.Path) > 0 && !findsPrograms {
			f.warnings = append(f.warnings, fmt.Sprintf("rule %d names programs: this system does not say whose a connection is, so it never matches", i+1))
		} else if len(r.App)+len(r.Path) > 0 && !alwaysFinds && f.tun != nil {
			f.warnings = append(f.warnings, fmt.Sprintf("rule %d names programs: only those of this machine are seen, not of other computers behind it", i+1))
		}
	}
	if s.adaptive, err = newSelection(f, catalog, sets); err != nil {
		return fail(err)
	}
	s.again = b.again
	return s, nil
}

type builder struct {
	c       *Core
	s, old  *state
	servers map[string]*config.Server
	groups  map[string]*config.Group
	made    []*node // new in this state
	again   []*node // groups of the state before
	left    map[string]error
}

// alive says why a name cannot be used; nil: it can.
func (b *builder) alive(id string) error {
	if b.s.nodes[id] != nil || id == route.Block {
		return nil
	}
	if err := b.left[id]; err != nil {
		return fmt.Errorf("the server %q cannot be used: %w", id, err)
	}
	return fmt.Errorf("there is no server or group %q", id)
}

// get returns the node with this id. path is what leads to it, to find a circle.
func (b *builder) get(id string, path []string) (*node, error) {
	if n := b.s.nodes[id]; n != nil {
		return n, nil
	}
	if err := b.left[id]; err != nil {
		return nil, err
	}
	if slices.Contains(path, id) {
		return nil, fmt.Errorf("servers and groups go through each other in a circle: %s", strings.Join(append(path, id), " → "))
	}
	path = append(slices.Clone(path), id)
	var n *node
	var err error
	if g := b.groups[id]; g != nil {
		n, err = b.group(g, path)
	} else if s := b.servers[id]; s != nil {
		n, err = b.server(s, path)
	} else {
		return nil, fmt.Errorf("there is no server or group %q", id)
	}
	if err != nil {
		if b.s.f.lenient {
			b.left[id] = err
			b.s.f.warnings = append(b.s.f.warnings, fmt.Sprintf("%s is left out: %v", id, err))
		}
		return nil, err
	}
	b.s.nodes[id] = n
	return n, nil
}

// same returns the node of the state before, if it is written in the same way and so is all that it depends on.
func (b *builder) same(id, mark string) *node {
	if b.old == nil {
		return nil
	}
	if n := b.old.nodes[id]; n != nil && n.mark == mark {
		return n
	}
	return nil
}

func markOf(what any, parts ...*node) (string, error) {
	raw, err := json.Marshal(what)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write(raw)
	for _, p := range parts {
		h.Write([]byte("\x00" + p.id + "\x00" + p.mark))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (b *builder) server(o *config.Server, path []string) (*node, error) {
	via := b.c.direct
	if o.Via != "" {
		var err error
		if via, err = b.get(o.Via, path); err != nil {
			return nil, fmt.Errorf("server %s: it goes through %s: %w", o.ID, o.Via, err)
		}
	}
	bare := *o
	bare.Name = "" // another name is not another server
	mark, err := markOf(bare, via)
	if err != nil {
		return nil, fmt.Errorf("server %s: %w", o.ID, err)
	}
	if n := b.same(o.ID, mark); n != nil {
		return n, nil
	}
	env := config.Env{Resolve: b.c.resolve(o.ID), ECH: b.c.ech}
	n := &node{id: o.ID, mark: mark, kind: o.Protocol, at: uni.NewTarget(o.Address, o.Port),
		onePeer: o.Protocol == config.VLESS && o.PlainUDP && o.Flow == "" && o.Multiplex == nil}
	if w := o.WireGuard; w != nil && len(w.Peers) > 0 {
		n.at = uni.NewTarget(w.Peers[0].Address, w.Peers[0].Port)
	}
	n.packets = slices.Contains([]string{config.Hysteria, config.HysteriaV1, config.Tuic, config.WireGuardP, config.IKEv2Proto, config.L2TPProto}, o.Protocol) ||
		o.Transport != nil && slices.Contains([]string{"mkcp", "kcp"}, o.Transport.Type) || o.Naive != nil && o.Naive.QUIC || o.TrustTunnel != nil && o.TrustTunnel.QUIC ||
		o.Mieru != nil && o.Mieru.UDP
	build := func() (uni.Outbound, error) { return bare.Build(via, env) }
	if n.out, err = build(); err != nil {
		return nil, fmt.Errorf("server %s: %w", o.ID, err)
	}
	if t := o.Transport; o.Multiplex != nil || t != nil && slices.Contains([]string{"grpc", "http", "h2", "xhttp", "splithttp"}, t.Type) {
		n.build = build
	}
	b.made = append(b.made, n)
	return n, nil
}

// kept is a member of a group of the engine: it belongs to the state, not to the group.
type kept struct{ *node }

func (kept) Close() error { return nil }

func (b *builder) group(o *config.Group, path []string) (*node, error) {
	g := &group{id: o.ID, kind: o.Type, link: o.URL, interval: defaultInterval, better: tolerance, interrupt: o.Interrupt, results: map[*node]result{}, log: b.c.log}
	if g.kind == "random" {
		g.kind = kindBalance
	}
	if g.link == "" {
		g.link = defaultProbe
	}
	if d, err := time.ParseDuration(o.Interval); err == nil && d >= minInterval {
		g.interval = d
	}
	if o.Tolerance > 0 {
		g.better = time.Duration(o.Tolerance) * time.Millisecond
	}
	for _, id := range o.Members {
		m, err := b.get(id, path)
		if err != nil {
			if !b.s.f.lenient {
				return nil, err
			}
			if id == o.Default { // to choose another one in silence would lead the traffic somewhere else
				return nil, fmt.Errorf("group %s: the chosen server %q cannot be used: %w", o.ID, id, err)
			}
			continue
		}
		g.members = append(g.members, m)
	}
	if len(g.members) == 0 {
		return nil, fmt.Errorf("group %s: none of its servers can be used", o.ID)
	}
	if o.Probe != nil || o.Type == "least-load" {
		return b.balancer(o, g.members)
	}
	g.chosen = g.members[0]
	if o.Default != "" && g.kind == kindSelect {
		if g.chosen = b.s.nodes[o.Default]; g.chosen == nil || !slices.Contains(g.members, g.chosen) {
			return nil, fmt.Errorf("group %s: the chosen server %q is not in it", o.ID, o.Default)
		}
	}
	g.first = g.chosen
	mark, err := markOf([]any{g.kind, g.link, g.interval, g.better, g.interrupt, g.chosen.id}, g.members...)
	if err != nil {
		return nil, err
	}
	if n := b.same(o.ID, mark); n != nil {
		b.again = append(b.again, n)
		return n, nil
	}
	if b.old != nil {
		if n := b.old.nodes[o.ID]; n != nil && n.group != nil {
			g.inherit(n.group)
		}
	}
	n := &node{id: o.ID, mark: mark, group: g}
	b.made = append(b.made, n)
	return n, nil
}

// balancer is a group that measures and chooses exactly like a balancer of a subscription says.
func (b *builder) balancer(o *config.Group, members []*node) (*node, error) {
	mark, err := markOf([]any{o.Type, o.Probe, o.Load, o.Default}, members...)
	if err != nil {
		return nil, err
	}
	if n := b.same(o.ID, mark); n != nil {
		return n, nil
	}
	c := enginegroup.Config{Load: o.Load, Strategy: enginegroup.Random, First: kept{members[0]}}
	switch o.Type {
	case "round-robin":
		c.Strategy = enginegroup.RoundRobin
	case "urltest":
		c.Strategy = enginegroup.LeastPing
	case "least-load":
		c.Strategy = enginegroup.LeastLoad
	}
	if o.Probe != nil {
		p := *o.Probe
		p.Direct = b.c.direct
		c.Probe = &p
	} else if c.Strategy != enginegroup.Random && c.Strategy != enginegroup.RoundRobin {
		return nil, fmt.Errorf("group %s: nobody measures its servers", o.ID)
	}
	for _, m := range members {
		c.Members = append(c.Members, enginegroup.Member{Tag: m.id, Outbound: kept{m}})
		if m.id == o.Default {
			c.Fallback = kept{m}
		}
	}
	n := &node{id: o.ID, mark: mark, kind: "balancer", out: enginegroup.New(c)}
	b.made = append(b.made, n)
	return n, nil
}

// ---------- the names that the core itself needs ----------

// asking marks the way of a question to a DNS server. If its own name has to be found on the way, the system is asked:
// asking ourselves would go in a circle.
type asking struct{}

type dnsWay struct{ n *node }

func (w dnsWay) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	return w.n.DialTCP(context.WithValue(ctx, asking{}, true), to)
}

func (w dnsWay) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	return w.n.ListenUDP(context.WithValue(ctx, asking{}, true), first)
}

// dialer is the way to the DNS servers of a profile.
func (s *state) dialer(name string) (uni.Dialer, error) {
	n := s.nodes[name]
	if n == nil {
		return nil, fmt.Errorf("there is no server or group %q", name)
	}
	return dnsWay{n}, nil
}

// resolve finds the address of a name for a server that carries only addresses (WireGuard). It outlives the state.
func (c *Core) resolve(id string) func(context.Context, string) ([]netip.Addr, error) {
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		s := c.state.Load()
		if ctx.Value(asking{}) != nil || s == nil {
			return c.system.lookup(ctx, host)
		}
		return s.policy.addresses(ctx, s, &asked{}, host, route.Decision{Route: id})
	}
}

// serverNames finds the address of a server by its name.
func (c *Core) serverNames(ctx context.Context, host string) ([]netip.Addr, error) {
	if n, ok := ctx.Value(namesKey{}).(*names); ok && strings.EqualFold(n.host, host) {
		return n.find(ctx)
	}
	s := c.state.Load()
	if s == nil || s.f.resolver == "" || s.f.resolver == dns.System || ctx.Value(asking{}) != nil {
		return c.system.lookup(ctx, host)
	}
	inner := context.WithValue(ctx, asking{}, true)
	list, err := both(func(typ uint16) (*mdns.Msg, error) { return s.resolver.Ask(inner, question(host, typ), s.f.resolver) })
	if err != nil && ctx.Err() == nil {
		c.log.often("names", "the DNS server for the names of the servers does not answer, the system is asked: ", err)
		return c.system.lookup(ctx, host)
	}
	return list, err
}

// ech asks for the keys that hide the name of a server: like its address, they are found by the system.
func (c *Core) ech(ctx context.Context, name string) ([]byte, time.Duration, error) {
	r, err := c.system.exchange(ctx, dns.ECHQuestion(name))
	if err != nil {
		return nil, 0, err
	}
	return dns.ECHKeys(r)
}

func addresses(r *mdns.Msg) (out []netip.Addr) {
	for _, x := range r.Answer {
		var raw []byte
		switch x := x.(type) {
		case *mdns.A:
			raw = x.A
		case *mdns.AAAA:
			raw = x.AAAA
		}
		if a, ok := netip.AddrFromSlice(raw); ok {
			out = append(out, a.Unmap())
		}
	}
	return
}

// both asks for the addresses of both kinds at once.
func both(ask func(typ uint16) (*mdns.Msg, error)) ([]netip.Addr, error) {
	type answer struct {
		list []netip.Addr
		err  error
	}
	one := func(typ uint16) answer {
		r, err := ask(typ)
		if err != nil {
			return answer{err: err}
		}
		return answer{list: addresses(r)}
	}
	six := make(chan answer, 1)
	go func() { six <- one(mdns.TypeAAAA) }()
	a, b := one(mdns.TypeA), <-six
	if list := append(a.list, b.list...); len(list) > 0 {
		return list, nil
	}
	return nil, errors.Join(errors.New("no address"), a.err, b.err)
}

func question(name string, typ uint16) *mdns.Msg {
	return (&mdns.Msg{}).SetQuestion(mdns.Fqdn(route.Host(name)), typ)
}

// ---------- the decision ----------

// Explanation is a decision together with who will be asked for the address.
type Explanation struct {
	route.Decision
	DNSProfile string `json:"dns_profile,omitempty"`
	DNSRoute   string `json:"dns_route,omitempty"`
}

// right says whether an open connection may stay on the server it goes through.
func (s *state) right(r *relayed) bool {
	v := s.policy.decide(context.Background(), s, &asked{Conn: r.conn, from: r.from, pid: r.pid})
	return v.node != nil && v.node.carries(r.leaf)
}

// touch wakes the groups that the rules lead to: they are measured from the beginning.
func (s *state) touch() {
	seen := map[*node]bool{}
	var visit func(n *node)
	visit = func(n *node) {
		if n == nil || n.group == nil || seen[n] {
			return
		}
		seen[n] = true
		n.group.touch()
		if n.group.kind == kindSelect {
			visit(n.group.current())
			return
		}
		for _, m := range n.group.members {
			visit(m)
		}
	}
	for _, id := range s.policy.roots() {
		visit(s.nodes[id])
	}
}
