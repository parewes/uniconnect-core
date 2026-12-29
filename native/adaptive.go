//go:build !lite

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
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/adaptive"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// Services that are to open without a server: package uni/adaptive changes the first packets of their connections. Here is
// what it needs from the core: whose a connection is, the way past the tunnel, the network this machine is in.

const hasAdaptive = true

// AdaptiveOptions name the services that are to be got through without a server.
type AdaptiveOptions struct {
	Services []string `json:"services"`
	// Define are services that the catalog does not have, or more of what belongs to one that it has.
	Define []route.Service `json:"define,omitempty"`
	// Probes are links that have to open, for services the core has no links of its own for.
	Probes map[string][]string `json:"probes,omitempty"`
	// Driver is the folder with WinDivert. Only for Windows.
	Driver string `json:"driver,omitempty"`
	// State is the file where the core remembers what works in which network.
	State string `json:"state,omitempty"`
}

// control in "probes" are sites to check whether there is internet, instead of adaptive.Control.
const control = "control"

// untouchable says why a service of the catalog must not be here.
func untouchable(k route.Known) string {
	switch {
	case k.Group == "ai":
		return "neural networks are not blocked on the way, they refuse by the country: they need a server"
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

func newSelection(f *format, catalog route.Catalog, sets route.Sets) (*selection, error) {
	if empty(f.Adaptive) {
		return nil, nil
	}
	s := &selection{}
	if err := strict(f.Adaptive, &s.options); err != nil {
		return nil, fmt.Errorf("adaptive: %w", err)
	}
	if len(s.options.Services) == 0 {
		return nil, nil
	}
	if catalog == nil {
		catalog = route.NewCatalog(route.Builtin())
	}
	only := route.Config{Default: route.Block}
	for _, id := range s.options.Services {
		fail := func(why string) error { return fmt.Errorf("adaptive: %s: %s", id, why) }
		if id == control {
			return nil, fail("the name is taken")
		}
		if slices.ContainsFunc(s.services, func(x adaptive.Service) bool { return x.ID == id }) {
			return nil, fail("it is there twice")
		}
		if k, listed := catalog[id]; listed {
			if why := untouchable(k); why != "" {
				return nil, fail(why)
			}
		}
		one := route.Service{ID: id}
		if i := slices.IndexFunc(s.options.Define, func(x route.Service) bool { return x.ID == id }); i >= 0 {
			one = s.options.Define[i]
		} else if i := slices.IndexFunc(f.Services, func(x route.Service) bool { return x.ID == id }); i >= 0 {
			one = f.Services[i]
		}
		if f.ordered == nil { // the rules of Desktop are looked at for every connection
			if at := f.wayOf(id); at != route.Direct {
				return nil, fail(fmt.Sprintf("it goes to %q; it is for what goes \"direct\"", at))
			}
		}
		x, known := adaptive.Known[id]
		x.ID = id
		if links := s.options.Probes[id]; len(links) > 0 {
			x.Probes = links
		} else if !known && len(one.Match)+len(one.Apps) == 0 { // with sites or programs of its own nothing is checked, see Picker.blind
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
	for id := range s.options.Probes {
		if id != control && !slices.Contains(s.options.Services, id) {
			return nil, fmt.Errorf("adaptive: there are links for %q, but it is not among the services", id)
		}
	}
	var err error
	if s.table, _, err = route.New(only, catalog, sets, nil); err != nil { // the warnings are those of the rules
		return nil, fmt.Errorf("adaptive: %w", err)
	}
	never := route.Config{Default: route.Direct}
	for id, k := range catalog {
		if k.Group == "ai" {
			never.Services = append(never.Services, route.Service{ID: id, Route: route.Block})
		}
	}
	if s.never, _, err = route.New(never, catalog, sets, nil); err != nil {
		return nil, fmt.Errorf("adaptive: %w", err)
	}
	return s, nil
}

// wayOf is where the rules of version 3 send a service.
func (f *format) wayOf(id string) string {
	at := f.Default
	for _, r := range f.Rules {
		if slices.Contains(r.Service, id) {
			at = r.Route
		}
	}
	for _, x := range f.Services {
		if x.ID == id && x.Route != "" {
			at = x.Route
		}
	}
	return at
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

// guard keeps the module that changes packets: one for the whole program, whatever happens to the config.
type guard struct {
	c        *Core
	openWire func(adaptive.WireOptions) (adaptive.Wire, error) // a test puts its own
	limits   adaptive.Limits

	mu      sync.Mutex
	closed  bool
	on      *guarded
	problem string
	lossy   bool // it has been in the way: off until the owner changes something
	again   *time.Timer
	key     string
	opens   func(x *guarded, links []string) bool // a test puts its own
	state   atomic.Pointer[state]                 // the rules in force
}

type guarded struct {
	engine  *adaptive.Engine
	picker  *adaptive.Picker
	wire    adaptive.Wire
	network atomic.Value // string
	update  *time.Timer

	try       func(ctx context.Context, part, link string, test func(string, uint16)) error
	verifying sync.Mutex
}

func newGuard(c *Core) *guard { return &guard{c: c, openWire: adaptive.OpenWire} }

// use makes the guard serve these rules; without adaptive services nothing is caught any more. An error does not stop the
// core, everything else works without it.
func (g *guard) use(s *state) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	if s.adaptive == nil {
		g.state.Store(nil)
		g.stop()
		g.key, g.problem, g.lossy = "", "", false
		return
	}
	g.state.Store(s)
	raw, _ := json.Marshal(s.adaptive.options)
	if (g.on != nil || g.lossy) && g.key == string(raw) {
		return // only the rules around it are new
	}
	g.stop()
	g.key, g.problem, g.lossy = string(raw), "", false
	if err := g.start(s); err != nil {
		g.problem = err.Error()
		g.c.log.warn(err, "; everything else works")
	}
}

func (g *guard) inDir(name string) string {
	if name == "" || filepath.IsAbs(name) || g.c.dir == "" {
		return name
	}
	return filepath.Join(g.c.dir, name)
}

func (g *guard) start(s *state) error {
	o := s.adaptive.options
	w := adaptive.WireOptions{Driver: g.inDir(o.Driver)}
	if t := s.f.tun; t != nil { // what goes into our own tunnel comes out again, and is seen then
		i, err := net.InterfaceByName(t.InterfaceName)
		if err != nil {
			return fmt.Errorf("adaptive: the interface %s is not found: %w", t.InterfaceName, err)
		}
		w.Skip = []uint32{uint32(i.Index)}
	}
	x := &guarded{engine: adaptive.NewEngine()}
	x.network.Store(networkMark(g.c.out.network()))
	var err error
	if x.wire, err = g.openWire(w); err != nil {
		return err
	}
	x.engine.Match = g.match
	prober := &adaptive.Prober{Direct: g.c.out, Lookup: g.lookup}
	open := adaptive.Control
	if links := o.Probes[control]; len(links) > 0 {
		open = links
	}
	x.try = prober.Try
	x.picker = adaptive.NewPicker(x.engine, adaptive.Env{Try: prober.Try, Network: func() string { return x.network.Load().(string) }, Control: open,
		Offline: func() { go g.verify(x, open) }, Log: func(s string) { g.c.log.info(s) }}, adaptive.OpenStore(g.inDir(o.State)), s.adaptive.services, g.limits)
	go func() {
		err := x.engine.Run(x.wire)
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.on == x { // nobody has stopped it
			g.problem = "adaptive: packets are not caught any more: " + err.Error()
			g.lossy = errors.Is(err, adaptive.ErrLost)
			g.c.log.warn(g.problem)
			g.stop()
		}
	}()
	g.on = x
	go func() { // first whether ordinary connections still work with the module in between
		if g.verify(x, open) {
			x.picker.Enter()
		}
	}()
	return nil
}

const (
	inTheWay   = "adaptive: sites opened directly do not open while the module works, and open without it: it is switched off"
	verifyTime = 5 * time.Second
	verifyRest = 30 * time.Second
)

// verify makes sure that the module does not cut the connections it has nothing to do with. If links that nobody blocks do not
// open, the module steps aside and they are tried without it: when they open then, it is the module that is in the way (a driver,
// a firewall that does not let its packets out), and it stays off. When they do not, there is no internet, and it comes back later.
func (g *guard) verify(x *guarded, links []string) bool {
	x.verifying.Lock()
	defer x.verifying.Unlock()
	works := g.opens
	if works == nil {
		works = g.open
	}
	if g.running() != x {
		return false
	}
	if works(x, links) {
		return true
	}
	g.mu.Lock()
	if g.on != x {
		g.mu.Unlock()
		return false
	}
	g.stop()
	g.mu.Unlock()
	alone := works(x, links)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.on != nil || g.state.Load() == nil {
		return false
	}
	if alone {
		g.problem, g.lossy = inTheWay, true
		g.c.log.warn(g.problem)
		return false
	}
	g.problem = "adaptive: there is no internet, the module waits"
	key := g.key
	g.again = time.AfterFunc(verifyRest, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if s := g.state.Load(); s != nil && !g.closed && g.on == nil && g.key == key {
			g.problem = ""
			if err := g.start(s); err != nil {
				g.problem = err.Error()
			}
		}
	})
	return false
}

// open says whether any of the links opens directly, with no strategy.
func (g *guard) open(x *guarded, links []string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), verifyTime)
	defer cancel()
	done := make(chan bool, len(links))
	for _, link := range links {
		go func() { done <- x.try(ctx, adaptive.Web, link, func(string, uint16) {}) == nil }()
	}
	for range links {
		if <-done {
			return true
		}
	}
	return len(links) == 0
}

func (g *guard) stop() {
	if g.again != nil {
		g.again.Stop()
		g.again = nil
	}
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
}

// close lets all packets pass again.
func (g *guard) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	g.state.Store(nil)
	g.stop()
}

func (g *guard) running() *guarded {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.on
}

// networkMark names a network. What it is made of does not go into the file, only its hash.
func networkMark(s string) string {
	if s == "" {
		return "default"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// networkChanged waits until it is quiet and looks whether it is another network.
func (g *guard) networkChanged() {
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
		if g.state.Load() == nil || g.running() != x {
			return
		}
		if now := networkMark(g.c.out.network()); now != x.network.Load().(string) {
			x.network.Store(now)
			x.picker.Enter()
		}
	})
}

// match finds the service of a connection that has not come through the core: of a program that does not use the proxy.
func (g *guard) match(f adaptive.Flow) string {
	s := g.state.Load()
	if s == nil {
		return ""
	}
	c := route.Conn{Network: f.Network, Domain: f.Host, IP: f.To.Addr(), Port: f.To.Port()}
	service := s.adaptive.service(c)
	if service == "" && !f.Voice {
		return ""
	}
	// who has opened it: our own connections to servers may carry the name of any site
	path, _ := g.c.programOf(f.Network, f.From, f.To)
	if alwaysFinds && path == "" || ourselves(path) {
		return ""
	}
	c.Path = path
	return s.adaptive.service(c)
}

var ownPath = sync.OnceValue(func() string {
	own, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Clean(longPath(own)) // as programOf says it
})

func ourselves(path string) bool {
	return path != "" && strings.EqualFold(filepath.Clean(path), ownPath())
}

// lookup asks the DNS that the service itself uses.
func (g *guard) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	s := g.state.Load()
	if s == nil {
		return nil, errors.New("adaptive: the rules are gone")
	}
	return s.policy.addresses(ctx, s, &asked{}, host, route.Decision{Route: route.Direct})
}

// ---------- connections through the core ----------

// serviceKey is where a connection that is dialed directly says which service it belongs to.
type serviceKey struct{}

// watch marks a connection of an adaptive service. It is called when the connection is known to go past the servers.
func (g *guard) watch(ctx context.Context, s *state, x *asked) context.Context {
	if s.adaptive == nil {
		return ctx
	}
	c := x.Conn
	c.Path = x.program()
	service := s.adaptive.service(c)
	if service == "" {
		return ctx
	}
	on := g.running()
	if on == nil {
		return ctx
	}
	return context.WithValue(ctx, serviceKey{}, &watched{on, service})
}

type watched struct {
	on      *guarded
	service string
}

func watchedConnOf(ctx context.Context, c net.Conn, err error) (net.Conn, error) {
	w, _ := ctx.Value(serviceKey{}).(*watched)
	if w == nil {
		return c, err
	}
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			w.on.picker.Report(w.service, false)
		}
		return c, err
	}
	a, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		return c, nil
	}
	w.on.engine.Track("tcp", uint16(a.Port), w.service) // before anything is sent
	return &watchedConn{Conn: c, w: w, port: uint16(a.Port), opened: time.Now()}, nil
}

func watchedPacketsOf(ctx context.Context, pc uni.PacketConn, local net.Addr) uni.PacketConn {
	w, _ := ctx.Value(serviceKey{}).(*watched)
	a, ok := local.(*net.UDPAddr)
	if w == nil || !ok {
		return pc
	}
	port := uint16(a.Port)
	w.on.engine.Track("udp", port, w.service)
	return &watchedPackets{PacketConn: pc, end: sync.OnceFunc(func() { w.on.engine.Forget("udp", port) })}
}

// patience: a site that has said nothing for so long is blocked; a program that hangs up earlier has changed its mind.
const patience = 3 * time.Second

type watchedConn struct {
	net.Conn
	w         *watched
	port      uint16
	opened    time.Time
	got, sent atomic.Bool
	reset     atomic.Bool
	once      sync.Once
}

func (c *watchedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		if !c.got.Swap(true) {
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
		c.w.on.engine.Forget("tcp", c.port)
		if c.sent.Load() && !c.got.Load() && (c.reset.Load() || time.Since(c.opened) > patience) {
			c.w.on.picker.Report(c.w.service, false)
		}
	})
	return err
}

func (c *watchedConn) Upstream() any { return c.Conn }

func (c *watchedConn) CloseWrite() error {
	if x, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return x.CloseWrite()
	}
	return errors.ErrUnsupported
}

type watchedPackets struct {
	uni.PacketConn
	end func()
}

func (c *watchedPackets) Close() error {
	err := c.PacketConn.Close()
	c.end()
	return err
}

// ---------- for people ----------

// AdaptiveStatus says how the services are got through.
type AdaptiveStatus struct {
	On       bool              `json:"on"`
	Problem  string            `json:"problem,omitempty"` // why it is not, although the config wants it
	Services []adaptive.Status `json:"services"`
	// Own are the strategies that the core has made itself.
	Own []adaptive.Own `json:"own"`
}

// Adaptive says how the services of "adaptive" are got through.
func (c *Core) Adaptive() any {
	g := c.guard
	g.mu.Lock()
	defer g.mu.Unlock()
	s := AdaptiveStatus{On: g.on != nil, Problem: g.problem, Services: []adaptive.Status{}, Own: []adaptive.Own{}}
	if g.on != nil {
		s.Services = g.on.picker.Status()
		s.Own = append(s.Own, g.on.picker.Own()...)
	}
	return s
}

// Adapt looks for a way for the service now.
func (c *Core) Adapt(ctx context.Context, service string) error {
	x := c.guard.running()
	if x == nil {
		c.guard.mu.Lock()
		defer c.guard.mu.Unlock()
		if c.guard.problem != "" {
			return errors.New(c.guard.problem)
		}
		return errors.New("adaptive: there are no such services in the config")
	}
	_, err := x.picker.Pick(ctx, service)
	return err
}

// ChangeAdaptive gives a strategy that the core has made another tag, or switches it on or off; nil: as it is.
func (c *Core) ChangeAdaptive(id string, tag *string, off *bool) error {
	x := c.guard.running()
	if x == nil {
		return errors.New("adaptive: the module does not work now")
	}
	return x.picker.Change(id, tag, off)
}

// DropAdaptive deletes a strategy that the core has made.
func (c *Core) DropAdaptive(id string) error {
	x := c.guard.running()
	if x == nil {
		return errors.New("adaptive: the module does not work now")
	}
	return x.picker.Drop(id)
}

// Adapting says whether the first search is still going on.
func (c *Core) Adapting() bool {
	x := c.guard.running()
	return x != nil && slices.ContainsFunc(x.picker.Status(), func(s adaptive.Status) bool { return s.Searching || s.At.IsZero() })
}
