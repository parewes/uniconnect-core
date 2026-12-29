// Package ipnet makes an outbound of a VPN that carries whole IP packets: OpenVPN, OpenConnect, IKEv2, L2TP. The protocol
// brings the tunnel up and moves packets; here is a TCP/IP stack in place of a network card, the first use, the way back after
// a loss, and the names of sites.
package ipnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// Settings are what the server has given to this machine.
type Settings struct {
	Addresses []netip.Prefix
	MTU       int // of what goes into the tunnel; 0: 1400
}

// Tunnel is a connection to a VPN server that is up.
type Tunnel interface {
	Settings() Settings
	// Send takes an IP packet and does not keep it.
	Send(packet []byte) error
	// Done is closed when the tunnel is no more, Err says why.
	Done() <-chan struct{}
	Err() error
	Close() error
}

type Config struct {
	Name string // for messages
	// Connect brings a tunnel up. deliver takes the packets of the server and does not keep them; until Connect has returned
	// they are dropped.
	Connect func(ctx context.Context, deliver func(packet []byte)) (Tunnel, error)
	// Resolve finds the addresses of sites; nil: the resolver of the system.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

// Refused is an error that will not go away by itself: a wrong password, a certificate that is not valid. Trying again and
// again would only lock the account.
type Refused struct{ Err error }

func (r *Refused) Error() string { return r.Err.Error() }
func (r *Refused) Unwrap() error { return r.Err }

const (
	connectTime = 45 * time.Second
	firstRest   = 30 * time.Second // after a refusal
	mostRest    = 10 * time.Minute
)

type client struct {
	c      Config
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	up      *running
	going   *attempt
	refused error
	rest    time.Duration
	until   time.Time
}

type running struct {
	tunnel Tunnel
	stack  *netstack
	addrs  []netip.Prefix
}

type attempt struct {
	done chan struct{}
	up   *running
	err  error
}

func New(c Config) uni.Outbound {
	x := &client{c: c}
	x.ctx, x.cancel = context.WithCancel(context.Background())
	return x
}

func (x *client) fail(err error) error { return fmt.Errorf("%s: %w", x.c.Name, err) }

// start gives the tunnel that is up, or brings one up: whoever comes meanwhile waits for the same one.
func (x *client) start(ctx context.Context) (*running, error) {
	x.mu.Lock()
	if x.ctx.Err() != nil {
		x.mu.Unlock()
		return nil, net.ErrClosed
	}
	if x.up != nil {
		defer x.mu.Unlock()
		return x.up, nil
	}
	if x.refused != nil && time.Now().Before(x.until) {
		defer x.mu.Unlock()
		return nil, x.fail(x.refused)
	}
	a := x.going
	if a == nil {
		a = &attempt{done: make(chan struct{})}
		x.going = a
		go x.connect(a)
	}
	x.mu.Unlock()
	select {
	case <-a.done:
		if a.err != nil {
			return nil, x.fail(a.err)
		}
		return a.up, nil
	case <-ctx.Done():
		return nil, x.fail(fmt.Errorf("the tunnel is not up yet: %w", context.Cause(ctx)))
	}
}

func (x *client) connect(a *attempt) {
	ctx, cancel := context.WithTimeout(x.ctx, connectTime)
	defer cancel()
	up := &running{}
	var in sync.Mutex // the stack comes later than the first packets may
	deliver := func(p []byte) {
		in.Lock()
		s := up.stack
		in.Unlock()
		if s != nil {
			s.write(p)
		}
	}
	t, err := x.c.Connect(ctx, deliver)
	if err == nil {
		set := t.Settings()
		if len(set.Addresses) == 0 {
			err = errors.New("the server has given no address")
		} else {
			if set.MTU < 576 || set.MTU > 1500 {
				set.MTU = 1400
			}
			var s *netstack
			if s, err = newStack(set.Addresses, set.MTU); err == nil {
				in.Lock()
				up.tunnel, up.stack, up.addrs = t, s, set.Addresses
				in.Unlock()
			}
		}
		if err != nil {
			_ = t.Close()
		}
	}
	x.mu.Lock()
	x.going = nil
	var no *Refused
	switch {
	case err == nil && x.ctx.Err() != nil:
		err = net.ErrClosed
		up.close()
	case err == nil:
		x.up, x.refused, x.rest = up, nil, 0
		go x.pump(up)
	case errors.As(err, &no):
		x.rest = min(max(firstRest, 2*x.rest), mostRest)
		x.refused, x.until = err, time.Now().Add(x.rest)
	default:
		x.refused = nil
	}
	a.up, a.err = up, err
	x.mu.Unlock()
	close(a.done)
}

// pump moves packets out until the tunnel ends.
func (x *client) pump(up *running) {
	go func() {
		<-up.tunnel.Done()
		x.mu.Lock()
		if x.up == up {
			x.up = nil // the next connection brings another one up
		}
		x.mu.Unlock()
		up.close()
	}()
	for {
		p := up.stack.read()
		if p == nil {
			return
		}
		_ = up.tunnel.Send(p)
	}
}

func (r *running) close() {
	if r.tunnel != nil {
		_ = r.tunnel.Close()
	}
	if r.stack != nil {
		r.stack.close()
	}
}

func (x *client) resolve(ctx context.Context, up *running, to uni.Target) (netip.AddrPort, error) {
	if !to.IsDomain() {
		return netip.AddrPortFrom(to.IP, to.Port), nil
	}
	lookup := x.c.Resolve
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	list, err := lookup(ctx, to.Host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for _, a := range list { // the first the tunnel has an address for
		a = a.Unmap()
		if slices.ContainsFunc(up.addrs, func(p netip.Prefix) bool { return p.Addr().Is4() == a.Is4() }) {
			return netip.AddrPortFrom(a, to.Port), nil
		}
	}
	return netip.AddrPort{}, x.fail(errors.New("no usable address for " + to.Host))
}

func (x *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	up, err := x.start(ctx)
	if err != nil {
		return nil, err
	}
	at, err := x.resolve(ctx, up, to)
	if err != nil {
		return nil, err
	}
	c, err := up.stack.dialTCP(ctx, at)
	if err != nil {
		return nil, x.fail(err)
	}
	return c, nil
}

func (x *client) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	up, err := x.start(ctx)
	if err != nil {
		return nil, err
	}
	at, err := x.resolve(ctx, up, first)
	if err != nil {
		return nil, err
	}
	pc, err := up.stack.listenUDP(at)
	if err != nil {
		return nil, x.fail(err)
	}
	u := &packetConn{PacketConn: pc, x: x, up: up}
	if first.IsDomain() {
		u.remember(first, at)
	}
	return u, nil
}

// Reset drops the tunnel: the network has changed. The next connection brings another one up.
func (x *client) Reset() {
	x.mu.Lock()
	up := x.up
	x.up, x.refused, x.rest = nil, nil, 0
	x.mu.Unlock()
	if up != nil {
		up.close()
	}
}

func (x *client) Close() error {
	x.cancel()
	x.Reset()
	return nil
}

// packetConn gives the answers of a peer that is known by its name back under this name: the program asked for it.
type packetConn struct {
	net.PacketConn
	x      *client
	up     *running
	mu     sync.Mutex
	byName map[uni.Target]netip.AddrPort
	byAddr map[netip.AddrPort]uni.Target
}

func (c *packetConn) remember(name uni.Target, at netip.AddrPort) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byName == nil {
		c.byName, c.byAddr = map[uni.Target]netip.AddrPort{}, map[netip.AddrPort]uni.Target{}
	}
	c.byName[name], c.byAddr[at] = at, name
}

func (c *packetConn) WriteTo(p []byte, to uni.Target) (int, error) {
	at := netip.AddrPortFrom(to.IP, to.Port)
	if to.IsDomain() {
		c.mu.Lock()
		known, ok := c.byName[to]
		c.mu.Unlock()
		if at = known; !ok {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var err error
			if at, err = c.x.resolve(ctx, c.up, to); err != nil {
				return 0, err
			}
			c.remember(to, at)
		}
	}
	return c.PacketConn.WriteTo(p, net.UDPAddrFromAddrPort(at))
}

func (c *packetConn) ReadFrom(p []byte) (int, uni.Target, error) {
	n, from, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		return n, uni.Target{}, err
	}
	u, ok := from.(*net.UDPAddr)
	if !ok {
		return n, uni.Target{}, errors.New("unexpected address " + from.String())
	}
	at := netip.AddrPortFrom(u.AddrPort().Addr().Unmap(), uint16(u.Port))
	c.mu.Lock()
	name, known := c.byAddr[at]
	c.mu.Unlock()
	if known {
		return n, name, nil
	}
	return n, uni.Target{IP: at.Addr(), Port: at.Port()}, nil
}

// Window remembers the numbers of the packets that have come: a packet that somebody has recorded must not be taken twice.
type Window struct {
	mu   sync.Mutex
	top  uint64
	bits [windowSize / 64]uint64
}

const windowSize = 2048

// Take says whether the number is new. It is called after the packet has proved to be real.
func (w *Window) Take(n uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case n == 0 || n+windowSize <= w.top:
		return false
	case n > w.top:
		for i := w.top + 1; i <= n && i <= w.top+windowSize; i++ {
			w.bits[i/64%uint64(len(w.bits))] &^= 1 << (i % 64)
		}
		w.top = n
	}
	word, bit := &w.bits[n/64%uint64(len(w.bits))], uint64(1)<<(n%64)
	if *word&bit != 0 {
		return false
	}
	*word |= bit
	return true
}
