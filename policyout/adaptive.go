package policyout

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
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/process"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/adaptive"
	"github.com/parewes/uniconnect-core/v2/uni/route"
	"github.com/parewes/uniconnect-core/v2/uniout"
)

// AdaptiveOptions name the services that are to be got through without a server.
type AdaptiveOptions struct {
	Services []string `json:"services"`
	// Probes are links that have to open, for services the core has no links of its own for.
	Probes map[string][]string `json:"probes,omitempty"`
	// Driver is the folder with WinDivert. Only for Windows.
	Driver string `json:"driver,omitempty"`
	// State is the file where the core remembers what works in which network.
	State string `json:"state,omitempty"`
}

// adaptiveKnown are the services with links to check. The links are what a program of the service opens first.
var adaptiveKnown = map[string]adaptive.Service{
	"discord": {Probes: []string{"https://discord.com/", "https://gateway.discord.gg/", "https://cdn.discordapp.com/"}, Quic: true, Voice: true},
	"roblox":  {Probes: []string{"https://www.roblox.com/", "https://setup.rbxcdn.com/"}},
	"spotify": {Probes: []string{"https://open.spotify.com/", "https://i.scdn.co/"}},
}

// adaptiveControl opens everywhere: if it does not, there is no internet. "probes" may have others under this name.
var adaptiveControl = []string{"https://www.microsoft.com/", "https://ya.ru/"}

const control = "control"

// untouchable says why a service of the catalog must not be here.
func untouchable(k route.Known) string {
	switch {
	case k.Group == "ai":
		return "neural networks are not blocked on the way, they refuse by the country: they need a server"
	case k.ID == "youtube" || k.ID == "google":
		return "YouTube stays with the module of UniConnect Desktop"
	case k.ID == "telegram":
		return "Telegram is blocked by addresses, that does not help it"
	case k.Group == "countries" || k.Group == "safety":
		return "it is a list of sites, not a service"
	}
	return ""
}

// selection finds the adaptive service of a connection.
type selection struct {
	options  AdaptiveOptions
	services []adaptive.Service
	table    *route.Table
	never    *route.Table // whatever a service has in its lists
}

func newSelection(o AdaptiveOptions, cfg route.Config, catalog route.Catalog, sets route.Sets) (*selection, error) {
	s := &selection{options: o}
	only := route.Config{Default: route.Block}
	for _, id := range o.Services {
		fail := func(why string) error { return fmt.Errorf("adaptive: %s: %s", id, why) }
		if id == control {
			return nil, fail("the name is taken")
		}
		if slices.ContainsFunc(s.services, func(x adaptive.Service) bool { return x.ID == id }) {
			return nil, fail("it is there twice")
		}
		k, listed := catalog[id]
		if why := untouchable(k); listed && why != "" {
			return nil, fail(why)
		}
		one := route.Service{ID: id}
		at := cfg.Default
		for _, r := range cfg.Rules {
			if slices.Contains(r.Service, id) {
				at = r.Route
			}
		}
		if i := slices.IndexFunc(cfg.Services, func(x route.Service) bool { return x.ID == id }); i >= 0 {
			one = cfg.Services[i]
			if one.Route != "" {
				at = one.Route
			}
		}
		if at != route.Direct {
			return nil, fail(fmt.Sprintf("it goes to %q; it is for what goes \"direct\"", at))
		}
		x, known := adaptiveKnown[id]
		x.ID = id
		if links := o.Probes[id]; len(links) > 0 {
			x.Probes = links
		} else if !known {
			return nil, fail(`"probes" are needed: links that have to open`)
		}
		for _, link := range x.Probes {
			if !strings.HasPrefix(link, "https://") {
				return nil, fail(fmt.Sprintf("a link to check begins with https://, not %q", link))
			}
		}
		one.Route = route.Direct
		only.Services = append(only.Services, one)
		s.services = append(s.services, x)
	}
	for id := range o.Probes {
		if id != control && !slices.Contains(o.Services, id) {
			return nil, fmt.Errorf("adaptive: there are links for %q, but it is not among the services", id)
		}
	}
	var err error
	if s.table, _, err = route.New(only, catalog, sets, nil); err != nil { // the warnings are those of the rules
		return nil, fmt.Errorf("adaptive: %w", err)
	}
	never := route.Config{Default: route.Direct}
	for id, k := range catalog {
		if k.Group == "ai" || id == "youtube" {
			never.Services = append(never.Services, route.Service{ID: id, Route: route.Block})
		}
	}
	if s.never, _, err = route.New(never, catalog, sets, nil); err != nil {
		return nil, fmt.Errorf("adaptive: %w", err)
	}
	return s, nil
}

func (s *selection) service(c route.Conn) string {
	if s == nil || s.never.Decide(c).Level == route.LevelService {
		return ""
	}
	if d := s.table.Decide(c); d.Level == route.LevelService {
		return d.Rule
	}
	return ""
}

// Guard keeps the module that changes packets: one for the whole program, whatever happens to the config.
type Guard struct {
	openWire func(adaptive.WireOptions) (adaptive.Wire, error) // a test puts its own
	limits   adaptive.Limits

	mu      sync.Mutex
	closed  bool
	on      *guarded
	problem string
	key     string
	policy  atomic.Pointer[Outbound] // the rules in force
}

type guarded struct {
	engine  *adaptive.Engine
	picker  *adaptive.Picker
	wire    adaptive.Wire
	search  process.Searcher
	network atomic.Value // string
	update  *time.Timer
}

func NewGuard() *Guard { return &Guard{openWire: adaptive.OpenWire} }

// Use makes the guard serve these rules; nil or rules without adaptive services: nothing is caught any more. An error does
// not stop the core, everything else works without it.
func (g *Guard) Use(h *Outbound) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	if h == nil || h.selection == nil {
		g.policy.Store(nil)
		g.stop()
		g.key, g.problem = "", ""
		return
	}
	g.policy.Store(h)
	raw, _ := json.Marshal(h.selection.options)
	if g.on != nil && g.key == string(raw) {
		return // only the rules around it are new
	}
	g.stop()
	g.key, g.problem = string(raw), ""
	if err := g.start(h); err != nil {
		g.problem = err.Error()
		h.logger.Warn(err, "; everything else works")
	}
}

func (g *Guard) start(h *Outbound) error {
	o := h.selection.options
	skip, err := tunnels(h.ctx)
	if err != nil {
		return err
	}
	w := adaptive.WireOptions{Skip: skip}
	if o.Driver != "" {
		w.Driver = filemanager.BasePath(h.ctx, o.Driver)
	}
	x := &guarded{engine: adaptive.NewEngine()}
	x.network.Store(networkOf(h.ctx))
	if x.search, err = process.NewSearcher(process.Config{Logger: h.logger}); err != nil {
		return fmt.Errorf("adaptive: %w", err) // without it our own connections to servers could not be told from others
	}
	if x.wire, err = g.openWire(w); err != nil {
		_ = x.search.Close()
		return err
	}
	x.engine.Match = func(f adaptive.Flow) string { return g.match(x, f) }
	state := ""
	if o.State != "" {
		state = filemanager.BasePath(h.ctx, o.State)
	}
	prober := &adaptive.Prober{Direct: probeDialer{g}, Lookup: g.lookup, RootCAs: adapter.RootPoolFromContext(h.ctx)}
	open := adaptiveControl
	if links := o.Probes[control]; len(links) > 0 {
		open = links
	}
	x.picker = adaptive.NewPicker(x.engine, adaptive.Env{Try: prober.Try, Network: func() string { return x.network.Load().(string) }, Control: open,
		Log: func(s string) { h.logger.Info(s) }}, adaptive.OpenStore(state), h.selection.services, g.limits)
	go func() {
		err := x.engine.Run(x.wire)
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.on == x { // nobody has stopped it
			g.problem = "adaptive: packets are not caught any more: " + err.Error()
			h.logger.Warn(g.problem)
			g.stop()
		}
	}()
	g.on = x
	x.picker.Enter()
	return nil
}

func (g *Guard) stop() {
	x := g.on
	if x == nil {
		return
	}
	g.on = nil
	if x.update != nil {
		x.update.Stop()
	}
	x.picker.Close()
	_ = x.wire.Close()
	_ = x.search.Close()
}

// Close lets all packets pass again.
func (g *Guard) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	g.policy.Store(nil)
	g.stop()
}

func (g *Guard) running() *guarded {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.on
}

// networkChanged: the adapter tells about every trifle, so it waits until it is quiet and looks whether it is another
// network.
func (g *Guard) networkChanged() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	x := g.on
	if x == nil {
		return
	}
	if x.update != nil {
		x.update.Stop()
	}
	x.update = time.AfterFunc(2*time.Second, func() {
		h := g.policy.Load()
		if h == nil || g.running() != x {
			return
		}
		if now := networkOf(h.ctx); now != x.network.Load().(string) {
			x.network.Store(now)
			x.picker.Enter()
		}
	})
}

// match finds the service of a connection that has not come through the core: of a program that does not use the proxy.
func (g *Guard) match(x *guarded, f adaptive.Flow) string {
	h := g.policy.Load()
	if h == nil {
		return ""
	}
	c := route.Conn{Network: f.Network, Domain: f.Host, IP: f.To.Addr(), Port: f.To.Port()}
	service := h.selection.service(c)
	if service == "" && !f.Voice {
		return ""
	}
	// who has opened it: our own connections to servers may carry the name of any site
	ctx, cancel := context.WithTimeout(h.ctx, time.Second)
	defer cancel()
	info, err := x.search.FindProcessInfo(ctx, f.Network, f.From, f.To)
	if err != nil || info == nil || info.ProcessPath == "" || ourselves(info.ProcessPath) {
		return ""
	}
	c.Path = longPath(info.ProcessPath)
	return h.selection.service(c)
}

func ourselves(path string) bool {
	own, err := os.Executable()
	return err == nil && strings.EqualFold(filepath.Clean(longPath(path)), filepath.Clean(longPath(own)))
}

// tunnels are the interfaces of our own TUN: what goes in there comes out again, and is seen then.
func tunnels(ctx context.Context) ([]uint32, error) {
	m := service.FromContext[adapter.NetworkManager](ctx)
	if m == nil || m.InterfaceMonitor() == nil {
		return nil, nil
	}
	var out []uint32
	for _, name := range m.InterfaceMonitor().MyInterfaces() {
		i, err := m.InterfaceFinder().ByName(name)
		if err != nil {
			if err = m.InterfaceFinder().Update(); err == nil {
				i, err = m.InterfaceFinder().ByName(name)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("adaptive: the interface %s is not found: %w", name, err)
		}
		out = append(out, uint32(i.Index))
	}
	return out, nil
}

// networkOf names the network this machine is in. What it is made of does not go into the file, only its hash.
func networkOf(ctx context.Context) string {
	m := service.FromContext[adapter.NetworkManager](ctx)
	if m == nil {
		return "default"
	}
	var parts []string
	prefixes := func(list []netip.Prefix) {
		for _, p := range list {
			if p.Addr().Is4() { // IPv6 changes by itself
				parts = append(parts, p.Masked().String())
			}
		}
	}
	if i := m.DefaultNetworkInterface(); i != nil {
		parts = append(parts, i.Name, i.Type.String())
		for _, a := range i.Gateways {
			parts = append(parts, a.String())
		}
		parts = append(parts, i.DNSServers...)
		prefixes(i.Addresses)
	} else if x := m.InterfaceMonitor(); x != nil && x.DefaultInterface() != nil {
		parts = append(parts, x.DefaultInterface().Name)
		prefixes(x.DefaultInterface().Addresses)
	}
	if s := m.WIFIState().SSID; s != "" {
		parts = append(parts, "wifi "+s)
	}
	if len(parts) == 0 {
		return "default"
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:8])
}

// ---------- connections through the core ----------

// watched dials like the direct outbound and tells the engine which service the connection is for.
type watched struct {
	dialer.ParallelNetworkDialer
	on      *guarded
	service string
}

// watch returns the dialer for a connection of a service; d itself if there is nothing to do.
func (g *Guard) watch(d N.Dialer, service string) N.Dialer {
	if service == "" {
		return d
	}
	x := g.running()
	p, ok := d.(dialer.ParallelNetworkDialer)
	if x == nil || !ok {
		return d
	}
	return &watched{p, x, service}
}

func portOf(a net.Addr) uint16 {
	switch a := a.(type) {
	case *net.TCPAddr:
		return uint16(a.Port)
	case *net.UDPAddr:
		return uint16(a.Port)
	}
	return M.SocksaddrFromNet(a).Port
}

func (w *watched) conn(network string, c net.Conn, err error) (net.Conn, error) {
	if err != nil || c == nil {
		if err != nil && N.NetworkName(network) == N.NetworkTCP && !errors.Is(err, context.Canceled) {
			w.on.picker.Report(w.service, false)
		}
		return c, err
	}
	port := portOf(c.LocalAddr())
	if port == 0 {
		return c, nil
	}
	name := N.NetworkName(network)
	w.on.engine.Track(name, port, w.service) // before anything is sent
	x := &watchedConn{Conn: c, w: w, port: port, network: name, opened: time.Now()}
	return x, nil
}

func (w *watched) packets(pc net.PacketConn, err error) (net.PacketConn, error) {
	if err != nil {
		return pc, err
	}
	port := portOf(pc.LocalAddr())
	if port == 0 {
		return pc, nil
	}
	w.on.engine.Track(N.NetworkUDP, port, w.service)
	return &watchedPackets{PacketConn: pc, close: sync.OnceFunc(func() { w.on.engine.Forget(N.NetworkUDP, port) })}, nil
}

func (w *watched) DialContext(ctx context.Context, network string, to M.Socksaddr) (net.Conn, error) {
	c, err := w.ParallelNetworkDialer.DialContext(ctx, network, to)
	return w.conn(network, c, err)
}

func (w *watched) DialParallelNetwork(ctx context.Context, network string, to M.Socksaddr, list []netip.Addr, strategy *C.NetworkStrategy, types, fallback []C.InterfaceType, delay time.Duration) (net.Conn, error) {
	c, err := w.ParallelNetworkDialer.DialParallelNetwork(ctx, network, to, list, strategy, types, fallback, delay)
	return w.conn(network, c, err)
}

func (w *watched) ListenPacket(ctx context.Context, to M.Socksaddr) (net.PacketConn, error) {
	return w.packets(w.ParallelNetworkDialer.ListenPacket(ctx, to))
}

func (w *watched) ListenSerialNetworkPacket(ctx context.Context, to M.Socksaddr, list []netip.Addr, strategy *C.NetworkStrategy, types, fallback []C.InterfaceType, delay time.Duration) (net.PacketConn, netip.Addr, error) {
	pc, a, err := w.ParallelNetworkDialer.ListenSerialNetworkPacket(ctx, to, list, strategy, types, fallback, delay)
	pc, err = w.packets(pc, err)
	return pc, a, err
}

// patience: a site that has said nothing for so long is blocked; a program that hangs up earlier has changed its mind.
const patience = 3 * time.Second

type watchedConn struct {
	net.Conn
	w         *watched
	network   string
	port      uint16
	opened    time.Time
	got, sent atomic.Bool
	reset     atomic.Bool
	once      sync.Once
}

func (c *watchedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		if !c.got.Swap(true) && c.network == N.NetworkTCP {
			c.w.on.picker.Report(c.w.service, true)
		}
	} else if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, os.ErrDeadlineExceeded) {
		c.reset.Store(true)
	}
	return n, err
}

func (c *watchedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.sent.Store(true)
	}
	return n, err
}

func (c *watchedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.w.on.engine.Forget(c.network, c.port)
		if c.network == N.NetworkTCP && c.sent.Load() && !c.got.Load() && (c.reset.Load() || time.Since(c.opened) > patience) {
			c.w.on.picker.Report(c.w.service, false)
		}
	})
	return err
}

// sing copies past us once we know enough.
func (c *watchedConn) Upstream() any           { return c.Conn }
func (c *watchedConn) ReaderReplaceable() bool { return c.got.Load() }
func (c *watchedConn) WriterReplaceable() bool { return c.sent.Load() }

type watchedPackets struct {
	net.PacketConn
	close func()
}

func (c *watchedPackets) Close() error {
	err := c.PacketConn.Close()
	c.close()
	return err
}

func (c *watchedPackets) Upstream() any           { return c.PacketConn }
func (c *watchedPackets) ReaderReplaceable() bool { return true }
func (c *watchedPackets) WriterReplaceable() bool { return true }

// ---------- checks ----------

var errNoRules = errors.New("adaptive: the rules are gone")

// probeDialer goes past the servers and the TUN, like the connections of the service itself.
type probeDialer struct{ g *Guard }

func (d probeDialer) direct() (uni.Dialer, error) {
	h := d.g.policy.Load()
	if h == nil || h.outs[route.Direct] == nil {
		return nil, errNoRules
	}
	return uniout.NewDialer(h.outs[route.Direct], route.Direct, true), nil
}

func (d probeDialer) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	x, err := d.direct()
	if err != nil {
		return nil, err
	}
	return x.DialTCP(ctx, to)
}

func (d probeDialer) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	x, err := d.direct()
	if err != nil {
		return nil, err
	}
	return x.ListenUDP(ctx, first)
}

// lookup asks the DNS that the service itself uses.
func (g *Guard) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	h := g.policy.Load()
	if h == nil {
		return nil, errNoRules
	}
	return h.lookup(ctx, host, h.table.Decide(route.Conn{Network: N.NetworkTCP, Domain: host, Port: 443}))
}

// ---------- for people ----------

// AdaptiveStatus says how the services are got through.
type AdaptiveStatus struct {
	On       bool              `json:"on"`
	Problem  string            `json:"problem,omitempty"` // why it is not, although the config wants it
	Services []adaptive.Status `json:"services"`
}

func (g *Guard) Status() AdaptiveStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := AdaptiveStatus{On: g.on != nil, Problem: g.problem, Services: []adaptive.Status{}}
	if g.on != nil {
		s.Services = g.on.picker.Status()
	}
	return s
}

// Pick looks for a way for the service now.
func (g *Guard) Pick(ctx context.Context, service string) error {
	x := g.running()
	if x == nil {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.problem != "" {
			return errors.New(g.problem)
		}
		return errors.New("adaptive: there are no such services in the config")
	}
	_, err := x.picker.Pick(ctx, service)
	return err
}
