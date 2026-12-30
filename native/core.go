// Package native is UniConnect Core: the engine of UniConnect (package uni) and everything around it that makes a program out
// of it. It works on its own, without an application: it reads a config, opens a tunnel interface and proxies, decides where
// every connection goes, answers DNS, measures servers and tells about all of that over HTTP. Nothing of sing-box, Xray or
// mihomo is in it.
//
//	netstack.go, tun_*.go      packets of the tunnel interface become connections (gVisor is the TCP/IP stack)
//	inbound.go                 SOCKS5 and HTTP proxies
//	conn.go, udp.go            what happens to a connection
//	sniff.go                   the name of the site in its first bytes
//	program_*.go               whose connection it is
//	policy.go                  the decision: rules of version 3 (package route) or an ordered list
//	format.go, format2.go      reading the two kinds of configs
//	state.go                   a config in force: servers, rules, DNS profiles
//	group.go                   several servers as one
//	dns.go, sysdns_*.go        questions of the programs and the resolver of the system
//	srs.go                     lists of sites and addresses
//	egress*.go                 our own connections: past the tunnel, through the network card
//	api.go, measure.go         what the application around the core asks
//	adaptive.go                getting through without a server; not in the profile "lite"
//
// Profiles are build tags: "lite", none (Lite Adaptive) and "full". They leave packages out of the program, not only switch
// them off.
package native

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// CoreVersion is set by the build.
var CoreVersion = "dev"

// Version is the name, the version and the profile of the program.
func Version() string { return "uniconnect-core " + CoreVersion + " (" + ProfileName + ")" }

// Environment is the Go runtime and target platform.
func Environment() string {
	return fmt.Sprintf("%s %s/%s", runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

type Options struct {
	// Config is of version 3, see docs/FORMAT3.md, or the one that UniConnect Desktop writes.
	Config []byte
	Memory MemoryOptions
	// Dir is where files of the core are: drivers, what the adaptive module remembers. Empty: the current directory.
	Dir string
}

// Core is a created core. It is safe to call Close more than once.
type Core struct {
	log    *logger
	out    *egress
	direct *node
	system *systemDNS
	state  atomic.Pointer[state]
	memory MemoryOptions
	dir    string
	files  setFiles
	delays delays
	mode   atomic.Value // string: what "clash_mode" in rules is compared with

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup // what has to end before Close returns

	mu      sync.Mutex // Start, Reload, Close
	started bool
	closed  bool
	retired []*node // replaced, still open for those who are just going through them

	stack   *netstack
	tunnel  io.Closer // routes and filters around the tunnel interface
	dns     []*dnsServer
	proxies map[string]*proxyServer // by the tag
	api     *apiServer
	guard   *guard // adaptive
	seen    seen   // names by the addresses that our DNS has given out

	connMu    sync.Mutex
	conns     map[*relayed]struct{}
	streams   int // of them TCP
	mostConns int // so many fit into the memory
	ids       atomic.Uint64
	total     [places]counter
	udp       udpTable
	asked     chan struct{} // room for questions to DNS
}

// RestartError says that a change needs a new start.
type RestartError struct{ What string }

func (e *RestartError) Error() string { return "restart required: " + e.What }

const (
	retireAfter  = 10 * time.Second
	networkEvery = 5 * time.Second
	mostQuestion = 256 // questions to DNS at once
)

// New checks the config and makes the servers. Nothing is opened or dialed before Start.
func New(o Options) (*Core, error) {
	f, err := parse(o.Config)
	if err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	if o.Memory.small() {
		uni.SaveMemory()
	}
	c := &Core{log: newLogger(f.Log), memory: o.Memory, dir: o.Dir, conns: map[*relayed]struct{}{}, proxies: map[string]*proxyServer{}, asked: make(chan struct{}, mostQuestion)}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.mostConns, c.udp.most = o.Memory.capacity()
	c.udp.init(c)
	c.out = newEgress(c.serverNames)
	c.out.set(f)
	c.system = &systemDNS{out: c.out}
	c.direct = &node{id: route.Direct, kind: route.Direct, out: c.out}
	c.guard = newGuard(c)
	c.setMode(f)
	s, err := c.build(f, nil)
	if err != nil {
		c.cancel()
		return nil, err
	}
	c.state.Store(s)
	return c, nil
}

func (c *Core) setMode(f *format) {
	mode := "Rule"
	if f.api != nil && f.api.Mode != "" {
		mode = f.api.Mode
	}
	c.mode.Store(mode)
}

func (c *Core) modeNow() string {
	mode, _ := c.mode.Load().(string)
	return mode
}

// warnings of a config go into the log when it comes into force, not when it is only checked.
func (c *Core) warnings(s *state) {
	for _, w := range s.f.warnings {
		c.log.warn(w)
	}
}

// Check says what is wrong with a config.
func Check(content []byte) error {
	c, err := New(Options{Config: content, Memory: MemoryOptions{Keep: true}})
	if err != nil {
		return err
	}
	return c.Close()
}

// Start opens the tunnel interface and the DNS servers.
func (c *Core) Start() (err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started || c.closed {
		return errors.New("the core has been started already")
	}
	c.started = true
	c.memory.apply()
	defer func() {
		if err != nil {
			c.shut()
		}
	}()
	s := c.state.Load()
	c.warnings(s)
	for _, o := range s.f.dnsIn {
		d, err := c.listenDNS(o)
		if err != nil {
			return fmt.Errorf("dns: %w", err)
		}
		c.dns = append(c.dns, d)
	}
	if o := s.f.tun; o != nil {
		if err := c.openTunnel(o); err != nil {
			return fmt.Errorf("tun: %w", err)
		}
	}
	if err := c.setProxies(s.f.proxies); err != nil {
		return err
	}
	c.guard.use(s)
	if s.f.api != nil { // the last one: who waits for it knows that everything else is open
		if c.api, err = c.serveAPI(s.f.api); err != nil {
			return fmt.Errorf("the API: %w", err)
		}
	}
	s.touch()
	c.wg.Go(c.watchNetwork)
	c.wg.Go(c.udp.sweep)
	if !c.memory.Keep && !c.memory.NoReclaim {
		c.wg.Go(func() { reclaim(c.ctx) })
	}
	c.log.info(Version(), " has started, servers: ", len(s.f.servers))
	return nil
}

// Close ends everything and returns when it has ended.
func (c *Core) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.shut()
	return nil
}

// shut is under mu.
func (c *Core) shut() {
	if c.closed {
		return
	}
	c.closed = true
	c.cancel()
	if c.api != nil {
		c.api.close()
	}
	c.guard.close()
	_ = c.setProxies(nil)
	for _, d := range c.dns {
		d.close()
	}
	if c.tunnel != nil {
		_ = c.tunnel.Close()
	}
	c.udp.closeAll()
	c.closeConns(func(*relayed) bool { return true })
	if c.stack != nil {
		c.stack.close() // the interface goes away with it
	}
	c.wg.Wait()
	s := c.state.Load()
	_ = s.resolver.Close()
	for _, n := range s.nodes {
		n.close()
	}
	for _, n := range c.retired {
		n.close()
	}
	c.out.stop()
}

func (c *Core) openTunnel(o *tunOptions) error {
	dev, err := openTUN(o, c.dir, c.log)
	if err != nil {
		return err
	}
	if c.stack, err = newNetstack(dev, o.MTU, c, o.Tag); err != nil {
		_ = dev.Close()
		return err
	}
	c.stack.start()
	if o.AutoRoute { // only when somebody reads the packets
		if c.tunnel, err = route_(o, dev, c.log); err != nil {
			return err
		}
	}
	c.log.info("the tunnel interface ", o.InterfaceName, " is up")
	return nil
}

// Reload puts another config in force. Connections whose way has not changed go on. After an error the config before is in
// force; *RestartError means that the change is right but needs a new start.
func (c *Core) Reload(content []byte) error { return c.replace(content, false) }

// Renew is Reload that also opens anew all connections to servers.
func (c *Core) Renew(content []byte) error { return c.replace(content, true) }

func (c *Core) replace(content []byte, anew bool) error {
	f, err := parse(content)
	if err != nil {
		return fmt.Errorf("decode config: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	old := c.state.Load()
	if f.fixed() != old.f.fixed() { // whoever starts anew must not find out only then that the config is wrong
		s, err := c.build(f, nil)
		if err != nil {
			return err
		}
		c.discard(s)
		return &RestartError{"inbound tun"}
	}
	if o := old.f.api; c.started && (o == nil) != (f.api == nil) || o != nil && f.api != nil && (o.Listen != f.api.Listen || o.Secret != f.api.Secret || o.UI != f.api.UI) {
		return &RestartError{"experimental"}
	}
	s, err := c.build(f, old)
	if err != nil {
		return err
	}
	if c.started {
		if err := c.setProxies(f.proxies); err != nil {
			_ = c.setProxies(old.f.proxies)
			c.discard(s, old)
			return err
		}
	}
	c.log.set(f.Log)
	c.out.set(f)
	c.setMode(f)
	for _, n := range s.again { // whatever has been chosen since the last config, this one says what is right now
		n.group.choose(n.group.first)
	}
	c.state.Store(s)
	if c.started {
		c.warnings(s)
		s.touch()
		c.guard.use(s)
	}
	c.rematch(s)
	if anew {
		for _, n := range s.nodes {
			n.networkChanged()
		}
	}

	alive := map[*node]bool{}
	for _, n := range s.nodes {
		alive[n] = true
	}
	var gone []*node
	for _, n := range old.nodes {
		if !alive[n] {
			gone = append(gone, n)
		}
	}
	c.retired = append(c.retired, gone...)
	c.wg.Go(func() { // somebody may be just going through them
		pause(c.ctx, retireAfter)
		_ = old.resolver.Close()
		if c.ctx.Err() != nil {
			return // Close does the rest
		}
		for _, n := range gone {
			n.close()
		}
	})
	return nil
}

// discard closes a state that has never been in force. What it shares with keep stays.
func (c *Core) discard(s *state, keep ...*state) {
	_ = s.resolver.Close()
	for id, n := range s.nodes {
		if n != c.direct && !slices.ContainsFunc(keep, func(k *state) bool { return k.nodes[id] == n }) {
			n.close()
		}
	}
}

// rematch asks the new rules about everything that is open.
func (c *Core) rematch(s *state) {
	c.closeConns(func(r *relayed) bool { return r.conn.Network == "tcp" && !s.right(r) })
	c.udp.rematch(s)
}

// Explain says where a connection would go and why. Nothing is dialed.
func (c *Core) Explain(x route.Conn) (Explanation, error) {
	s := c.state.Load()
	return s.policy.explain(s, x), nil
}

// Dialer is the way through a server or a group, for a program that has the core inside: whatever is dialed there does not go
// through the rules.
func (c *Core) Dialer(id string) (uni.Dialer, error) {
	s := c.state.Load()
	if n := s.nodes[id]; n != nil {
		return n, nil
	}
	if err := s.f.left[id]; err != nil {
		return nil, err
	}
	return nil, errNoWay
}

// ServerEngine is a server and what it runs on: always the engine of UniConnect, or nothing.
type ServerEngine struct {
	Tag    string `json:"tag"`
	Type   string `json:"type,omitempty"`
	Engine string `json:"engine,omitempty"`
	Why    string `json:"why,omitempty"` // it cannot be used
}

// Engines lists the servers of the config in their order.
func (c *Core) Engines() []ServerEngine {
	out := []ServerEngine{}
	f := c.state.Load().f
	for _, s := range f.servers {
		if f.left[s.ID] == nil {
			out = append(out, ServerEngine{Tag: s.ID, Type: s.Protocol, Engine: "uniconnect"})
		}
	}
	for _, id := range slices.Sorted(maps.Keys(f.left)) {
		out = append(out, ServerEngine{Tag: id, Why: f.left[id].Error()})
	}
	return out
}

// ---------- the network ----------

// watchNetwork drops the connections when the address of the router changes: they are dead, but nobody would say so for
// minutes.
func (c *Core) watchNetwork() {
	last := c.out.network()
	for pause(c.ctx, networkEvery) {
		now := c.out.network()
		if now == "" || now == last {
			continue
		}
		if last != "" {
			c.log.warn("the network has changed: connections are opened anew")
			s := c.state.Load() // not under mu: Close waits for us with it
			for _, n := range s.nodes {
				n.networkChanged()
			}
			s.resolver.Reset()
			c.guard.networkChanged()
			c.closeConns(func(*relayed) bool { return true })
			c.udp.closeAll()
		}
		last = now
	}
}
