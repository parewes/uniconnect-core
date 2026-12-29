package native

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

const (
	mostPeers     = 256 // of one socket of a program
	waitingRoom   = 24  // packets that wait until the way is open
	flowQueue     = 64  // packets that wait to be sent
	udpIdle       = 2 * time.Minute
	udpShortIdle  = 20 * time.Second // time servers: one question, one answer
	refusedFor    = 3 * time.Second  // after a failure
	helloPatience = 150 * time.Millisecond
	packetBuffer  = 4 << 10
)

// udpTable is the address translation for UDP. All packets of one socket of a program that go the same way share a packet
// socket of ours, so games and calls that talk to many others are seen by all of them under one address; only a server that
// cannot do that gets a socket for every address. The way is chosen for every destination: a rule about an address works even
// if the program uses one socket for everything.
type udpTable struct {
	c *Core

	mu      sync.Mutex
	sources map[netip.AddrPort]*origin
	flows   int
	most    int // so many flows fit into the memory
}

// socketOf is a socket of a program and the way back to it.
type socketOf struct {
	from    netip.AddrPort
	inbound string
	kind    string
	reply   func(p []byte, from, to netip.AddrPort)
	refuse  func(from, to netip.AddrPort, data []byte) // nil: nobody is told
	owner   netip.AddrPort                             // whose it is, if from is only a mark
	domain  string                                     // the peer is known by this name
}

// origin is a socket of a program.
type origin struct {
	socketOf
	peers map[netip.AddrPort]*peer
	flows map[*flow]struct{}
}

// peer is whom the program talks to.
type peer struct {
	conn    route.Conn
	flow    *flow // nil: not decided yet, or refused
	waiting [][]byte
	more    chan struct{} // there is something in waiting; nil: nobody looks at it
	last    time.Time
	refused time.Time // until then
	domain  string
	entry   *relayed // for the list of connections and the counters
}

// flow is a packet socket of a server.
type flow struct {
	route string
	leaf  *node
	card  uint32 // the network card, if it goes past the servers
	pc    uni.PacketConn
	out   chan outgoing
	first netip.AddrPort // the peer it was opened for
	idle  time.Duration
	last  atomic.Int64
	once  sync.Once
	ended chan struct{}
}

type outgoing struct {
	p  []byte
	to netip.AddrPort
}

func (u *udpTable) init(c *Core) { u.c, u.sources = c, map[netip.AddrPort]*origin{} }

// handle takes a packet over. It never waits: the tunnel interface is read by whoever calls it.
func (u *udpTable) handle(p []byte, a socketOf, to netip.AddrPort) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.c.ctx.Err() != nil {
		return
	}
	o := u.sources[a.from]
	if o == nil {
		o = &origin{socketOf: a, peers: map[netip.AddrPort]*peer{}, flows: map[*flow]struct{}{}}
		u.sources[a.from] = o
	}
	now := time.Now()
	x := o.peers[to]
	if x == nil {
		if len(o.peers) >= mostPeers {
			u.dropOldest(o)
		}
		x = &peer{domain: a.domain}
		o.peers[to] = x
	}
	x.last = now
	if x.flow != nil {
		if x.flow.alive() {
			u.send(x, outgoing{p, to})
			return
		}
		x.flow = nil // begin anew
		u.finish(x)
	}
	if now.Before(x.refused) {
		if o.refuse != nil {
			o.refuse(o.from, to, p)
		}
		return
	}
	if len(x.waiting) < waitingRoom {
		x.waiting = append(x.waiting, p)
	}
	if x.more == nil {
		x.more = make(chan struct{}, 1)
		go u.begin(o, x, to, x.more)
		return
	}
	select {
	case x.more <- struct{}{}:
	default:
	}
}

func (u *udpTable) dropOldest(o *origin) {
	var oldest netip.AddrPort
	var at time.Time
	for a, x := range o.peers {
		if x.more == nil && (at.IsZero() || x.last.Before(at)) {
			oldest, at = a, x.last
		}
	}
	if x := o.peers[oldest]; x != nil {
		u.finish(x)
	}
	delete(o.peers, oldest)
}

// finish takes a peer off the list of connections.
func (u *udpTable) finish(x *peer) {
	if x.entry != nil {
		u.c.forget(x.entry)
		x.entry = nil
	}
}

func (u *udpTable) send(x *peer, p outgoing) {
	if x.flow.send(p) && x.entry != nil {
		u.c.moved(x.entry, true, len(p.p))
	}
}

func (f *flow) send(x outgoing) bool {
	select {
	case f.out <- x:
		f.last.Store(time.Now().UnixNano())
		return true
	default: // the way is full: UDP loses packets, and programs know that
		return false
	}
}

func (f *flow) alive() bool {
	select {
	case <-f.ended:
		return false
	default:
		return true
	}
}

func (f *flow) stop() {
	f.once.Do(func() {
		close(f.ended)
		_ = f.pc.Close()
	})
}

// begin finds out what the first packets are, where they go, and opens the way.
func (u *udpTable) begin(o *origin, x *peer, to netip.AddrPort, more <-chan struct{}) {
	c := u.c
	q := &asked{Conn: route.Conn{Network: "udp", Inbound: o.inbound, Domain: x.domain, IP: to.Addr(), Port: to.Port()}, from: o.from}
	q.sniff = func([]string) (string, string) { return u.sniff(x, more) }
	q.owner = func() (string, uint32) {
		if o.owner.IsValid() {
			return c.programOf("udp", o.owner, netip.AddrPort{})
		}
		return c.programOf("udp", o.from, to)
	}
	for {
		s := c.state.Load()
		v := s.policy.decide(c.ctx, s, q)
		name := describe(to, q.Domain)
		if v.dns {
			u.questions(o, x, to)
			return
		}
		if v.node == nil {
			c.log.info(name, " (UDP) is blocked: ", v.Decision)
			u.refuse(o, x, q.Conn, to, udpIdle/4)
			return
		}
		f, err := u.open(o, v.node, v.Route, to, q, s.policy.remote(v.Route))
		if err != nil {
			if c.ctx.Err() == nil {
				c.failed(name, v.Route, "udp", err)
			}
			u.refuse(o, x, q.Conn, to, refusedFor)
			return
		}
		u.mu.Lock()
		if c.state.Load() != s { // the config has changed in the meantime
			u.mu.Unlock()
			continue
		}
		c.log.info(name, " (UDP) → ", v.Route, ": ", v.Decision)
		x.conn, x.flow = q.Conn, f
		r := c.newRelayed(q, v, f.leaf, o.kind)
		r.stop = func() { u.leave(o, x, to) }
		if c.track(r) {
			x.entry = r
		}
		for _, p := range x.waiting {
			u.send(x, outgoing{p, to})
		}
		x.waiting, x.more = nil, nil
		u.mu.Unlock()
		return
	}
}

// questions answers what turned out to be DNS on another port.
func (u *udpTable) questions(o *origin, x *peer, to netip.AddrPort) {
	u.mu.Lock()
	list := x.waiting
	delete(o.peers, to) // the next question is looked at again
	u.mu.Unlock()
	for _, p := range list {
		u.c.ask(p, o.inbound, o.from, func(out []byte) { o.reply(out, to, o.from) })
	}
}

// leave ends the talk with one peer; the socket goes when nobody uses it.
func (u *udpTable) leave(o *origin, x *peer, to netip.AddrPort) {
	u.mu.Lock()
	f := x.flow
	u.finish(x)
	if o.peers[to] == x {
		delete(o.peers, to)
	}
	for _, other := range o.peers {
		if other.flow == f {
			f = nil
			break
		}
	}
	u.mu.Unlock()
	if f != nil {
		f.stop()
	}
}

func (u *udpTable) refuse(o *origin, x *peer, conn route.Conn, to netip.AddrPort, d time.Duration) {
	u.mu.Lock()
	list := x.waiting
	x.conn, x.refused, x.waiting, x.more = conn, time.Now().Add(d), nil, nil
	u.mu.Unlock()
	if o.refuse != nil && len(list) > 0 {
		o.refuse(o.from, to, list[0])
	}
}

// sniff looks at the packets that have come. The name in QUIC may be spread over several of them.
func (u *udpTable) sniff(x *peer, more <-chan struct{}) (protocol, domain string) {
	var q quicHello
	late := time.NewTimer(helloPatience)
	defer late.Stop()
	for seen := 0; ; {
		u.mu.Lock()
		list := x.waiting
		u.mu.Unlock()
		for ; seen < len(list); seen++ {
			if protocol == "" {
				protocol = packetProtocol(list[seen])
			}
			if protocol != "quic" {
				return protocol, ""
			}
			q.add(list[seen])
		}
		if domain = q.name(); domain != "" || seen >= waitingRoom {
			return
		}
		select {
		case <-more:
		case <-late.C:
			return
		case <-u.c.ctx.Done():
			return
		}
	}
}

// open returns the packet socket for this route; one that the program has already is used again.
func (u *udpTable) open(o *origin, n *node, name string, to netip.AddrPort, q *asked, byName bool) (*flow, error) {
	card := u.c.out.card(to.Addr())
	u.mu.Lock()
	for f := range o.flows {
		if f.route == name && f.alive() && n.carries(f.leaf) && (!f.leaf.onePeer || f.first == to) && (f.leaf != u.c.direct || f.card == card) {
			f.last.Store(time.Now().UnixNano())
			u.mu.Unlock()
			return f, nil
		}
	}
	full := u.flows >= u.most
	u.mu.Unlock()
	if full {
		u.closeOldest()
	}
	ctx, cancel := context.WithTimeout(u.c.ctx, dialTimeout)
	defer cancel()
	if n.settled() == u.c.direct {
		ctx = u.c.guard.watch(ctx, u.c.state.Load(), q)
	}
	pc, leaf, err := n.listenUDP(ctx, q.target(byName && n.one()))
	if err != nil {
		return nil, err
	}
	f := &flow{route: name, leaf: leaf, card: card, pc: pc, first: to, idle: udpIdle, out: make(chan outgoing, flowQueue), ended: make(chan struct{})}
	if to.Port() == 123 {
		f.idle = udpShortIdle
	}
	f.last.Store(time.Now().UnixNano())
	u.mu.Lock()
	if u.c.ctx.Err() != nil {
		u.mu.Unlock()
		f.stop()
		return nil, net.ErrClosed
	}
	o.flows[f] = struct{}{}
	u.flows++
	if u.sources[o.from] == nil { // it was thrown away while we were dialing
		u.sources[o.from] = o
	}
	u.mu.Unlock()
	go u.write(f)
	go u.read(o, f)
	return f, nil
}

func (u *udpTable) write(f *flow) {
	for {
		select {
		case <-f.ended:
			return
		case x := <-f.out:
			if _, err := f.pc.WriteTo(x.p, uni.Target{IP: x.to.Addr(), Port: x.to.Port()}); err != nil && !temporary(err) {
				f.stop()
				return
			}
		}
	}
}

// temporary: a real socket has not taken this packet, but it may take the next one.
func temporary(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && strings.HasPrefix(op.Net, "udp") && !errors.Is(err, net.ErrClosed)
}

func (u *udpTable) read(o *origin, f *flow) {
	b := make([]byte, packetBuffer)
	failures := 0
	for {
		_ = f.pc.SetReadDeadline(time.Now().Add(f.idle))
		n, from, err := f.pc.ReadFrom(b)
		if tooLong(err) && len(b) == packetBuffer { // Windows calls that a mistake: this packet is lost, the next one is not
			b = make([]byte, 64<<10)
			continue
		}
		if err != nil {
			var late net.Error
			if errors.As(err, &late) && late.Timeout() {
				if time.Since(time.Unix(0, f.last.Load())) < f.idle {
					continue // the program is still sending
				}
				break
			}
			// a closed port on the other side comes back as an error of a real socket, which goes on working
			if failures++; f.alive() && temporary(err) && failures < 5 {
				continue
			}
			break
		}
		failures = 0
		f.last.Store(time.Now().UnixNano())
		at := netip.AddrPortFrom(from.IP, from.Port)
		if !from.IP.IsValid() { // the server calls the peer by a name; we know only one
			at = f.first
		}
		if n > 0 {
			u.mu.Lock()
			x := o.peers[at]
			if x == nil {
				x = o.peers[f.first]
			}
			var entry *relayed
			if x != nil {
				entry = x.entry
			}
			u.mu.Unlock()
			if entry != nil {
				u.c.moved(entry, false, n)
			}
			o.reply(b[:n], at, o.from)
		}
		if n == len(b) && len(b) == packetBuffer { // it was cut off: the next one will have enough room
			b = make([]byte, 64<<10)
		}
	}
	f.stop()
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(o.flows, f)
	u.flows--
	for _, x := range o.peers {
		if x.flow == f {
			u.finish(x)
		}
	}
}

func (u *udpTable) closeOldest() {
	u.mu.Lock()
	var oldest *flow
	for _, o := range u.sources {
		for f := range o.flows {
			if oldest == nil || f.last.Load() < oldest.last.Load() {
				oldest = f
			}
		}
	}
	u.mu.Unlock()
	if oldest != nil {
		u.c.log.often("udp", "there are ", u.most, " UDP sessions, more would not fit into the memory: the most silent one is closed")
		oldest.stop()
	}
}

// sweep throws away what nobody has used for a while.
func (u *udpTable) sweep() {
	for pause(u.c.ctx, udpIdle/8) {
		u.mu.Lock()
		now := time.Now()
		for a, o := range u.sources {
			for to, x := range o.peers {
				if x.more == nil && now.Sub(x.last) > udpIdle {
					u.finish(x)
					delete(o.peers, to)
				}
			}
			if len(o.peers) == 0 && len(o.flows) == 0 {
				delete(u.sources, a)
			}
		}
		u.mu.Unlock()
	}
}

// rematch asks the new rules about every peer. The next packet to one that has to go another way opens it.
func (u *udpTable) rematch(s *state) {
	u.mu.Lock()
	var gone []*flow
	for _, o := range u.sources {
		inUse := map[*flow]bool{}
		for to, x := range o.peers {
			switch {
			case x.more != nil: // begin looks at the state itself
				continue
			case x.flow == nil: // refused by the rules before, perhaps
				delete(o.peers, to)
			case s.right(&relayed{conn: x.conn, from: o.from, leaf: x.flow.leaf}):
				inUse[x.flow] = true
			default:
				u.finish(x)
				delete(o.peers, to)
			}
		}
		for f := range o.flows {
			if !inUse[f] {
				gone = append(gone, f)
			}
		}
	}
	u.mu.Unlock()
	for _, f := range gone {
		f.stop()
	}
}

func (u *udpTable) closeAll() {
	u.mu.Lock()
	var all []*flow
	for _, o := range u.sources {
		for f := range o.flows {
			all = append(all, f)
		}
	}
	u.mu.Unlock()
	for _, f := range all {
		f.stop()
	}
}
