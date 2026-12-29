package native

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/route"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

const (
	dialTimeout = 20 * time.Second
	smallBuffer = 2 << 10
	bigBuffer   = 32 << 10
	afterHalf   = 2 * time.Minute // one side has finished: so long may the other one be silent
)

// clientConn is a connection of a program.
type clientConn interface {
	net.Conn
	CloseWrite() error
	// Abort refuses the connection: the program sees that at once instead of an empty answer.
	Abort()
}

// arrival is a connection that a program has opened.
type arrival struct {
	client  clientConn
	inbound string // the tag
	kind    string // tun, socks, http
	from    netip.AddrPort
	to      netip.AddrPort // not valid: only the name is known
	domain  string
	port    uint16 // with a name
}

// Where the traffic goes, for the counters.
const (
	placeVPN = iota
	placeDirect
	placeLocal
	places
)

var placeNames = [places]string{"vpn", "direct", "local"}

type counter struct{ up, down atomic.Int64 }

func (c *counter) add(up bool, n int) {
	if up {
		c.up.Add(int64(n))
	} else {
		c.down.Add(int64(n))
	}
}

// relayed is an open connection, or packets between a program and one peer.
type relayed struct {
	id    string
	conn  route.Conn
	from  netip.AddrPort
	kind  string
	pid   uint32
	why   route.Decision
	chain []string // the server first, then the groups it was chosen by
	leaf  *node
	place int
	start time.Time
	stop  func()
	last  atomic.Int64 // when something came through, in nanoseconds
	size  counter
}

// moved counts bytes of a connection.
func (c *Core) moved(r *relayed, up bool, n int) {
	r.last.Store(time.Now().UnixNano())
	r.size.add(up, n)
	c.total[r.place].add(up, n)
}

func (c *Core) newRelayed(x *asked, v verdict, leaf *node, kind string) *relayed {
	r := &relayed{id: strconv.FormatUint(c.ids.Add(1), 36), conn: x.Conn, from: x.from, kind: kind, pid: x.pid, why: v.Decision, leaf: leaf, start: time.Now()}
	r.chain = v.node.chain(leaf)
	switch {
	case leaf != c.direct:
		r.place = placeVPN
	case x.IP.IsValid() && route.Private(x.IP):
		r.place = placeLocal
	default:
		r.place = placeDirect
	}
	r.last.Store(r.start.UnixNano())
	return r
}

func (c *Core) track(r *relayed) bool {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if c.ctx.Err() != nil {
		return false
	}
	c.conns[r] = struct{}{}
	if r.conn.Network == "tcp" {
		c.streams++
	}
	return true
}

func (c *Core) forget(r *relayed) {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	c.drop(r)
}

// drop is under connMu.
func (c *Core) drop(r *relayed) {
	if _, ok := c.conns[r]; ok {
		delete(c.conns, r)
		if r.conn.Network == "tcp" {
			c.streams--
		}
	}
}

// makeRoom closes a connection if there are as many as the memory is enough for: the one that has been silent for the longest
// time. Its program opens another one when it needs it; a new connection that is refused is a page that does not open.
func (c *Core) makeRoom() {
	c.connMu.Lock()
	var silent *relayed
	if c.streams >= c.mostConns {
		for r := range c.conns {
			if r.conn.Network == "tcp" && (silent == nil || r.last.Load() < silent.last.Load()) {
				silent = r
			}
		}
		if silent != nil {
			c.drop(silent)
		}
	}
	c.connMu.Unlock()
	if silent != nil {
		c.log.often("room", "there are ", c.mostConns, " connections, more would not fit into the memory: the most silent one is closed")
		silent.stop()
	}
}

// open lists what is open now.
func (c *Core) open() []*relayed {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	all := make([]*relayed, 0, len(c.conns))
	for r := range c.conns {
		all = append(all, r)
	}
	return all
}

func (c *Core) closeConns(which func(*relayed) bool) {
	for _, r := range c.open() {
		if which(r) {
			r.stop()
		}
	}
}

func describe(to netip.AddrPort, domain string) string {
	if domain != "" && to.IsValid() {
		return domain + " (" + to.String() + ")"
	}
	return to.String()
}

func (a *arrival) name(domain string) string {
	if !a.to.IsValid() {
		return net.JoinHostPort(a.domain, strconv.Itoa(int(a.port)))
	}
	return describe(a.to, domain)
}

// sniffer reads the beginning of a connection, as much as is needed to answer.
type sniffer struct {
	c     clientConn
	first []byte
	done  bool
	port  uint16
}

func (s *sniffer) sniff(kinds []string) (protocol, domain string) {
	if s.done || speaksFirst(s.port) {
		return "", ""
	}
	if s.first, protocol, domain = peek(s.c, s.first, kinds); protocol != "" || kinds == nil {
		s.done = true
	}
	if kinds != nil && protocol != "" && !slices.Contains(kinds, protocol) {
		return "", ""
	}
	return
}

// handleTCP takes a connection to the address to over.
func (c *Core) handleTCP(client clientConn, to netip.AddrPort, inbound string) {
	c.handle(arrival{client: client, to: to, inbound: inbound, kind: "tun"})
}

// names gives the addresses of the site of a connection to whoever dials it directly.
type names struct {
	host string
	find func(context.Context) ([]netip.Addr, error)
}

type namesKey struct{}

// handle does everything with a connection and returns when it has ended.
func (c *Core) handle(a arrival) {
	s := c.state.Load()
	port := a.port
	if a.to.IsValid() {
		port = a.to.Port()
	}
	if port == 53 && a.kind == "tun" && s.policy.hijacks() {
		c.serveStream(a.client, a.inbound, a.from)
		_ = a.client.Close()
		return
	}
	sn := &sniffer{c: a.client, port: port}
	x := &asked{Conn: route.Conn{Network: "tcp", Inbound: a.inbound, Domain: a.domain, IP: a.to.Addr(), Port: port}, from: a.from, sniff: sn.sniff}
	x.owner = func() (string, uint32) { return c.programOf("tcp", a.from, a.to) }
	ctx, cancel := context.WithTimeout(c.ctx, dialTimeout)
	defer cancel()
	x.find = func(ctx context.Context) ([]netip.Addr, error) {
		return s.policy.addresses(ctx, s, x, x.Domain, s.policy.decide(ctx, s, &asked{Conn: route.Conn{Network: "tcp", Inbound: a.inbound, Domain: x.Domain, Port: port, Path: x.Path}, from: x.from}).Decision)
	}
	v := s.policy.decide(ctx, s, x)
	x.sniff = nil
	name := a.name(x.Domain)
	switch {
	case v.dns:
		c.serveStream(&replayed{clientConn: a.client, first: sn.first}, a.inbound, a.from)
		_ = a.client.Close()
		return
	case v.node == nil:
		c.log.info(name, " is blocked: ", v.Decision)
		if v.drop {
			pause(c.ctx, 5*time.Second)
		}
		a.client.Abort()
		return
	}
	c.log.info(name, " → ", v.Route, ": ", v.Decision)
	way := withNames(ctx, x)
	if v.node.settled() == c.direct {
		way = c.guard.watch(way, s, x)
	}
	server, leaf, err := v.node.dialTCP(way, x.target(s.policy.remote(v.Route)))
	cancel()
	if err != nil {
		if c.ctx.Err() == nil {
			c.failed(name, v.Route, "tcp", err)
		}
		a.client.Abort()
		return
	}
	c.makeRoom()
	r := c.newRelayed(x, v, leaf, a.kind)
	var once sync.Once
	r.stop = func() {
		once.Do(func() {
			_ = a.client.Close()
			_ = server.Close()
		})
	}
	defer r.stop()
	if !c.track(r) {
		return
	}
	defer c.forget(r)
	if now := c.state.Load(); now != s && !now.right(r) { // the config has changed in the meantime
		return
	}
	if len(sn.first) > 0 {
		if _, err := server.Write(sn.first); err != nil {
			a.client.Abort()
			return
		}
		c.moved(r, true, len(sn.first))
		sn.first = nil
	}
	r.relay(c, a.client, server)
}

// target is what the server is asked for.
func (x *asked) target(byName bool) uni.Target {
	if x.IP.IsValid() && !(byName && x.Domain != "" && !route.Private(x.IP)) {
		return uni.Target{IP: x.IP, Port: x.Port}
	}
	return uni.Target{Host: x.Domain, Port: x.Port}
}

func withNames(ctx context.Context, x *asked) context.Context {
	if x.IP.IsValid() || x.Domain == "" {
		return ctx
	}
	return context.WithValue(ctx, namesKey{}, &names{host: x.Domain, find: func(ctx context.Context) ([]netip.Addr, error) {
		if err := x.resolve(ctx); err != nil && len(x.Resolved) == 0 {
			return nil, err
		}
		return x.Resolved, nil
	}})
}

// failed writes about a connection that has not been opened. That a site does not answer directly is not a mistake of the
// core, and there are many such sites: only the servers are worth an error.
func (c *Core) failed(name, way, network string, err error) {
	if way == route.Direct {
		c.log.repeat(levelWarn, "direct "+name, []any{name, " (", network, ") does not answer directly: ", err})
		return
	}
	c.log.repeat(levelError, way+" "+name, []any{name, " (", network, ") → ", way, ": ", err})
}

// relay copies in both directions and returns when both have ended.
func (r *relayed) relay(c *Core, client, server net.Conn) {
	var half atomic.Bool // one direction has ended
	run := func(to, from net.Conn, up bool) {
		err := r.pour(c, to, from, up, &half)
		if err == nil { // not every protocol can say "I have finished" without closing: then the other side is not told
			if err = wire.CloseWrite(to); errors.Is(err, errors.ErrUnsupported) {
				err = nil
			}
		}
		if err != nil || half.Swap(true) {
			r.stop()
			return
		}
		deadline := time.Now().Add(afterHalf) // for a read that waits already, pour moves it on
		_ = client.SetReadDeadline(deadline)
		_ = server.SetReadDeadline(deadline)
	}
	done := make(chan struct{})
	go func() {
		run(server, client, true)
		close(done)
	}()
	run(client, server, false)
	<-done
}

// pour copies until the end. A connection that waits holds only a small buffer: most of them wait most of the time.
func (r *relayed) pour(c *Core, to, from net.Conn, up bool, half *atomic.Bool) error {
	small := make([]byte, smallBuffer)
	b := small
	defer func() {
		if len(b) > smallBuffer {
			wire.Release(b)
		}
	}()
	for {
		if half.Load() {
			_ = from.SetReadDeadline(time.Now().Add(afterHalf))
		}
		n, err := from.Read(b)
		if n > 0 {
			if _, err := to.Write(b[:n]); err != nil {
				return err
			}
			c.moved(r, up, n)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch {
		case n == len(b) && len(b) == smallBuffer:
			b = wire.Buffer(bigBuffer)
		case n <= smallBuffer/2 && len(b) > smallBuffer:
			wire.Release(b)
			b = small
		}
	}
}

// replayed gives back what has been read already.
type replayed struct {
	clientConn
	first []byte
}

func (c *replayed) Read(p []byte) (int, error) {
	if len(c.first) > 0 {
		n := copy(p, c.first)
		c.first = c.first[n:]
		return n, nil
	}
	return c.clientConn.Read(p)
}

// socketConn is a connection of a program to one of our ports.
type socketConn struct{ *net.TCPConn }

func (c socketConn) Abort() {
	_ = c.SetLinger(0)
	_ = c.Close()
}
