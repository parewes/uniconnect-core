// Package policyout puts the routing and the DNS of our own (uni/route, uni/dns) into the program.
//
// sing-box still finds out what a connection is: the name inside of TLS, the program that has opened it, whether it is a
// DNS query. Everything after that is decided here. The outbound "policy" gets every connection, chooses the server and
// hands the connection over to it; the DNS server "policy" answers every query by the profile and over the route of the
// service the name belongs to.
package policyout

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/dns"
	"github.com/parewes/uniconnect-core/v2/uni/route"
	"github.com/parewes/uniconnect-core/v2/interop/uniout"
)

const Type = "policy"

type Options struct {
	Outbounds []string     `json:"outbounds"` // everything the rules may lead to
	Route     route.Config `json:"route"`
	DNS       dns.Config   `json:"dns"`
	System    string       `json:"system"`            // the DNS server that asks the system
	Sets      string       `json:"sets,omitempty"`    // the folder with geosite-*.srs and geoip-*.srs
	Catalog   string       `json:"catalog,omitempty"` // a file with a newer catalog of services

	Adaptive *AdaptiveOptions `json:"adaptive,omitempty"`
}

func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, Type, New)
}

// Trackers count the connections. sing-box gives them to its own router, which does not know where a connection goes in
// the end; so the program keeps them for us.
type Trackers interface {
	Trackers() []adapter.ConnectionTracker
}

var (
	_ adapter.ConnectionHandler       = (*Outbound)(nil)
	_ adapter.PacketConnectionHandler = (*Outbound)(nil)
	_ adapter.Referrer                = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
)

// Outbound decides for every connection where it goes.
type Outbound struct {
	outbound.Adapter
	ctx      context.Context
	logger   log.ContextLogger
	manager  adapter.OutboundManager
	table    *route.Table
	resolver *dns.Resolver
	targets  []string
	outs     map[string]adapter.Outbound

	selection *selection // nil: no adaptive services
	guard     *Guard
}

func New(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, o Options) (adapter.Outbound, error) {
	h := &Outbound{Adapter: outbound.NewAdapter(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, o.Outbounds), ctx: ctx, logger: logger,
		manager: service.FromContext[adapter.OutboundManager](ctx), targets: o.Outbounds, outs: map[string]adapter.Outbound{},
		guard: service.PtrFromContext[Guard](ctx)}
	known := func(name string) bool { return slices.Contains(o.Outbounds, name) }
	lists := [][]route.Known{route.Builtin()}
	if o.Catalog != "" {
		raw, err := os.ReadFile(filemanager.BasePath(ctx, o.Catalog))
		if err != nil {
			return nil, err
		}
		newer, err := route.ParseCatalog(raw)
		if err != nil {
			return nil, err
		}
		lists = append(lists, newer)
	}
	var sets route.Sets
	if o.Sets != "" {
		sets = openSets(ctx, filemanager.BasePath(ctx, o.Sets))
	}
	o.Route.Rules = slices.Clone(o.Route.Rules)
	for i, r := range o.Route.Rules {
		o.Route.Rules[i].Path = slices.Clone(r.Path)
		for j, p := range r.Path {
			o.Route.Rules[i].Path[j] = longPath(p)
		}
	}
	catalog := route.NewCatalog(lists...)
	table, warnings, err := route.New(o.Route, catalog, sets, known)
	if err != nil {
		return nil, err
	}
	for _, w := range warnings {
		logger.Warn(w)
	}
	h.table = table
	if o.Adaptive != nil && len(o.Adaptive.Services) > 0 {
		if h.selection, err = newSelection(*o.Adaptive, o.Route, catalog, sets); err != nil {
			return nil, err
		}
	}
	if h.resolver, err = dns.New(o.DNS, dns.Env{Dial: h.dialer, System: h.system(o.System), RootCAs: adapter.RootPoolFromContext(ctx)}, known); err != nil {
		return nil, err
	}
	check := func(who, profile string) error {
		if profile == "" {
			return nil
		}
		if err := h.resolver.Check(profile); err != nil {
			return fmt.Errorf("%s: %w", who, err)
		}
		return nil
	}
	for _, s := range o.Route.Services {
		if err := check("service "+s.ID, s.DNS); err != nil {
			return nil, err
		}
	}
	for i, r := range o.Route.Rules {
		if err := check(fmt.Sprintf("rule %d", i+1), r.DNS); err != nil {
			return nil, err
		}
	}
	return h, nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		scope.Add(h.resolver.Close)
	case adapter.StartStateStart:
		for _, tag := range h.targets {
			o, ok := h.manager.Outbound(tag)
			if !ok {
				return E.New("outbound not found: ", tag)
			}
			h.outs[tag] = o
		}
	}
	return nil
}

func (h *Outbound) References() ([]string, []string) { return h.targets, nil }

func (h *Outbound) InterfaceUpdated(context.Context) {
	h.resolver.Reset()
	if h.selection != nil {
		h.guard.networkChanged()
	}
}

func (h *Outbound) system(tag string) func(context.Context, *mdns.Msg) (*mdns.Msg, error) {
	manager := service.FromContext[adapter.DNSTransportManager](h.ctx)
	return func(ctx context.Context, q *mdns.Msg) (*mdns.Msg, error) {
		t, ok := manager.Transport(tag)
		if !ok {
			return nil, E.New("DNS server not found: ", tag)
		}
		return t.Exchange(ctx, q)
	}
}

// dialer is the way to the DNS servers of a profile. Past the servers the names of DNS servers are found by the system:
// asking ourselves would go in a circle.
func (h *Outbound) dialer(name string) (uni.Dialer, error) {
	if name == route.Direct {
		d, err := dialer.New(h.ctx, option.DialerOptions{}, true)
		if err != nil {
			return nil, err
		}
		return uniout.NewDialer(d, h.Tag(), true), nil
	}
	o := h.outs[name]
	if o == nil {
		return nil, E.New("outbound not found: ", name)
	}
	return uniout.NewDialer(o, h.Tag(), false), nil
}

// ---------- the decision ----------

func describe(md *adapter.InboundContext) route.Conn {
	c := route.Conn{Network: md.Network, Protocol: md.Protocol, Inbound: md.Inbound, Domain: md.Domain, Port: md.Destination.Port}
	if md.Destination.IsFqdn() {
		c.Domain, c.Resolved = md.Destination.Fqdn, md.DestinationAddresses
	} else {
		c.IP = md.Destination.Addr
	}
	if md.ProcessInfo != nil {
		c.Path = longPath(md.ProcessInfo.ProcessPath)
	}
	return c
}

func (h *Outbound) decide(ctx context.Context, md *adapter.InboundContext) (route.Decision, []netip.Addr) {
	c := describe(md)
	d := h.table.Decide(c)
	if h.table.NeedsAddress(c, d) { // only the name is known, and there are rules about addresses
		if list, err := h.lookup(ctx, c.Domain, d); err != nil {
			h.logger.DebugContext(ctx, "rules about addresses are skipped for ", c.Domain, ": ", err)
		} else if c.Resolved = list; len(list) > 0 {
			d = h.table.Decide(c)
		}
	}
	return d, c.Resolved
}

// Next says where a connection that is open already would go now; nil: nowhere, or it cannot be said without asking DNS.
func (h *Outbound) Next(md *adapter.InboundContext) adapter.Outbound {
	c := describe(md)
	d := h.table.Decide(c)
	if d.Route == route.Block || h.table.NeedsAddress(c, d) {
		return nil
	}
	return h.outs[d.Route]
}

// Explanation is a decision together with who will be asked for the address.
type Explanation struct {
	route.Decision
	DNSProfile string `json:"dns_profile,omitempty"`
	DNSRoute   string `json:"dns_route,omitempty"`
}

// Explain says where a connection would go and why. Nothing is dialed or asked.
func (h *Outbound) Explain(c route.Conn) Explanation {
	c.Path = longPath(c.Path)
	x := Explanation{Decision: h.table.Explain(c)}
	if c.Domain != "" {
		x.DNSProfile, x.DNSRoute = h.resolver.Plan(c.Domain, h.table.Decide(route.Conn{Domain: c.Domain, Path: c.Path, Inbound: c.Inbound}))
	}
	return x
}

// lookup finds the addresses of a name for a connection that goes by d.
func (h *Outbound) lookup(ctx context.Context, name string, d route.Decision) ([]netip.Addr, error) {
	type answer struct {
		list []netip.Addr
		err  error
	}
	ask := func(typ uint16) answer {
		r, err := h.resolver.Exchange(ctx, (&mdns.Msg{}).SetQuestion(mdns.Fqdn(route.Host(name)), typ), d)
		if err != nil {
			return answer{err: err}
		}
		return answer{list: adapter.DNSResponseAddresses(r)}
	}
	six := make(chan answer, 1)
	go func() { six <- ask(mdns.TypeAAAA) }()
	a, b := ask(mdns.TypeA), <-six
	list := append(a.list, b.list...)
	if len(list) == 0 {
		return nil, errors.Join(a.err, b.err)
	}
	return list, nil
}

// Exchange answers a DNS query.
func (h *Outbound) Exchange(ctx context.Context, q *mdns.Msg) (*mdns.Msg, error) {
	var c route.Conn
	if len(q.Question) == 1 {
		c.Domain = q.Question[0].Name
	}
	if md := adapter.ContextFrom(ctx); md != nil {
		c.Inbound = md.Inbound
		if md.ProcessInfo != nil {
			c.Path = longPath(md.ProcessInfo.ProcessPath)
		}
	}
	d := h.table.Decide(c)
	profile, via := h.resolver.Plan(c.Domain, d)
	h.logger.DebugContext(ctx, "dns ", strings.TrimSuffix(c.Domain, "."), ": ", profile, " via ", via, ", ", d.String())
	return h.resolver.Exchange(ctx, q, d)
}

// ---------- connections ----------

// reason is shown as the rule of a connection.
type reason struct{ d route.Decision }

func (r reason) Start() error                       { return nil }
func (r reason) Close() error                       { return nil }
func (r reason) Type() string                       { return Type }
func (r reason) Match(*adapter.InboundContext) bool { return true }
func (r reason) String() string                     { return r.d.String() }
func (r reason) Action() adapter.RuleAction         { return &R.RuleActionRoute{Outbound: r.d.Route} }

var errBlocked = errors.New("blocked")

// choice is where a connection goes. shown is what the trackers get: with the addresses that were found for the rules, so
// that after a reload the same rules can be asked again. The connection itself goes by the name.
type choice struct {
	chain []adapter.Outbound // down to the server
	rule  adapter.Rule
	shown adapter.InboundContext
	last  N.Dialer // what dials: the last of the chain, perhaps with an eye on it
}

func (h *Outbound) choose(ctx context.Context, network string, md *adapter.InboundContext) (*choice, error) {
	md.Network = network
	d, resolved := h.decide(ctx, md)
	name := md.Destination.String()
	if md.Domain != "" && !md.Destination.IsFqdn() {
		name = md.Domain + " (" + name + ")"
	}
	if d.Route == route.Block {
		h.logger.InfoContext(ctx, name, " is blocked: ", d.String())
		return nil, errBlocked
	}
	h.logger.InfoContext(ctx, name, " → ", d.Route, ": ", d.String())
	o := h.outs[d.Route]
	if o == nil {
		return nil, E.New("outbound not found: ", d.Route)
	}
	chain := []adapter.Outbound{o}
	for {
		g, ok := o.(adapter.OutboundGroup)
		if !ok {
			break
		}
		if o = g.Selected(network); o == nil {
			return nil, E.New(strings.ToUpper(network), " is not supported by outbound: ", g.Tag())
		}
		chain = append(chain, o)
	}
	if !slices.Contains(o.Network(), network) {
		return nil, E.New(strings.ToUpper(network), " is not supported by outbound: ", o.Tag())
	}
	if o.Type() == "direct" && md.Destination.IsFqdn() { // it would ask the system
		if len(resolved) == 0 {
			var err error
			if resolved, err = h.lookup(ctx, md.Destination.Fqdn, d); err != nil || len(resolved) == 0 {
				return nil, E.Errors(E.New("no address for ", md.Destination.Fqdn), err)
			}
		}
		md.DestinationAddresses = resolved
	}
	rule := reason{d}
	md.RouteRule, md.RouteOutbound, md.OutboundChain = rule.String(), d.Route, chain
	c := &choice{chain: chain, rule: rule, shown: *md, last: o}
	c.shown.DestinationAddresses = resolved
	if h.selection != nil && h.guard != nil && o.Type() == "direct" {
		x := describe(md)
		x.Resolved = resolved
		if s := h.selection.service(x); s != "" {
			c.last = h.guard.watch(o, s)
		}
	}
	return c, nil
}

func (h *Outbound) trackers() []adapter.ConnectionTracker {
	if t := service.FromContext[Trackers](h.ctx); t != nil {
		return t.Trackers()
	}
	return nil
}

// attach: when the group switches to another server, the connection is closed.
func attach(chain []adapter.Outbound, c io.Closer, onClose N.CloseHandlerFunc) N.CloseHandlerFunc {
	var detach []func()
	for _, o := range chain {
		if g, ok := o.(adapter.OutboundGroup); ok {
			detach = append(detach, g.AttachConnection(c))
		}
	}
	if len(detach) == 0 {
		return onClose
	}
	return N.AppendClose(onClose, func(error) {
		for _, f := range detach {
			f()
		}
	})
}

func (h *Outbound) refuse(ctx context.Context, c io.Closer, onClose N.CloseHandlerFunc, err error) {
	N.CloseOnHandshakeFailure(c, onClose, err)
	if !errors.Is(err, errBlocked) && !E.IsClosedOrCanceled(err) {
		h.logger.ErrorContext(ctx, err)
	}
}

func (h *Outbound) NewConnection(ctx context.Context, conn net.Conn, md adapter.InboundContext, onClose N.CloseHandlerFunc) {
	c, err := h.choose(ctx, N.NetworkTCP, &md)
	if err != nil {
		h.refuse(ctx, conn, onClose, err)
		return
	}
	for _, t := range h.trackers() {
		conn = t.RoutedConnection(ctx, conn, c.shown, c.rule, c.chain[0])
	}
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	onClose = attach(c.chain, conn, onClose)
	last := c.chain[len(c.chain)-1]
	if x, ok := last.(adapter.ConnectionHandler); ok {
		x.NewConnection(ctx, conn, md, onClose)
		return
	}
	service.FromContext[adapter.ConnectionManager](h.ctx).NewConnection(ctx, c.last, conn, md, onClose)
}

func (h *Outbound) NewPacketConnection(ctx context.Context, conn N.PacketConn, md adapter.InboundContext, onClose N.CloseHandlerFunc) {
	c, err := h.choose(ctx, N.NetworkUDP, &md)
	if err != nil {
		h.refuse(ctx, conn, onClose, err)
		return
	}
	for _, t := range h.trackers() {
		conn = t.RoutedPacketConnection(ctx, conn, c.shown, c.rule, c.chain[0])
	}
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	onClose = attach(c.chain, conn, onClose)
	last := c.chain[len(c.chain)-1]
	if x, ok := last.(adapter.PacketConnectionHandler); ok {
		x.NewPacketConnection(ctx, conn, md, onClose)
		return
	}
	service.FromContext[adapter.ConnectionManager](h.ctx).NewPacketConnection(ctx, c.last, conn, md, onClose)
}

// DialContext and ListenPacket are for those who use the policy like any other outbound.
func (h *Outbound) dial(ctx context.Context, network string, to M.Socksaddr) (context.Context, *adapter.InboundContext, N.Dialer, error) {
	ctx, md := adapter.ExtendContext(ctx)
	md.Destination = to
	if to.IsFqdn() {
		md.Domain = ""
	}
	c, err := h.choose(ctx, network, md)
	if err != nil {
		return nil, nil, nil, err
	}
	return ctx, md, c.last, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, to M.Socksaddr) (net.Conn, error) {
	ctx, md, d, err := h.dial(ctx, N.NetworkName(network), to)
	if err != nil {
		return nil, err
	}
	if len(md.DestinationAddresses) > 0 {
		return N.DialSerial(ctx, d, network, to, md.DestinationAddresses)
	}
	return d.DialContext(ctx, network, to)
}

func (h *Outbound) ListenPacket(ctx context.Context, to M.Socksaddr) (net.PacketConn, error) {
	ctx, md, d, err := h.dial(ctx, N.NetworkUDP, to)
	if err != nil {
		return nil, err
	}
	if len(md.DestinationAddresses) > 0 {
		pc, _, err := N.ListenSerial(ctx, d, to, md.DestinationAddresses)
		return pc, err
	}
	return d.ListenPacket(ctx, to)
}

// openSets reads lists from files: "geosite:openai" is geosite-openai.srs, or .json in the source format.
func openSets(ctx context.Context, dir string) route.Sets {
	open := map[string]route.Set{}
	return func(name string) (route.Set, error) {
		if s := open[name]; s != nil {
			return s, nil
		}
		base := strings.ReplaceAll(name, ":", "-")
		if strings.ContainsAny(base, `/\`) || strings.Contains(base, "..") {
			return nil, fmt.Errorf("bad name of a list %q", name)
		}
		s, err := readSet(ctx, filepath.Join(dir, base))
		if err != nil {
			return nil, err
		}
		open[name] = s
		return s, nil
	}
}
