package native

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// egress is the way past all servers, and the way to them. Its sockets belong to the network card that leads to the peer:
// otherwise, with our own tunnel in place, a connection to a server would go into the tunnel.
type egress struct {
	names func(context.Context, string) ([]netip.Addr, error)
	cards cards // of the system

	mu     sync.RWMutex
	bind   bool
	bind4  netip.Addr
	tunnel bool // our own tunnel takes everything: a socket that is not bound to a card would come back to us
}

var errNoNetwork = errors.New("there is no network but our own tunnel")

const (
	nextFamily = 250 * time.Millisecond // so long the first address may keep silent before the next one is tried as well
	mostTries  = 6
)

func newEgress(names func(context.Context, string) ([]netip.Addr, error)) *egress {
	e := &egress{names: names}
	e.cards.init()
	return e
}

func (e *egress) set(f *format) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.bind, e.bind4, e.tunnel = f.bindInterface, f.bind4, f.tun != nil && f.tun.AutoRoute
}

func (e *egress) stop() { e.cards.stop() }

func (e *egress) Close() error { return nil }

// card is the network card for a peer; 0: the system decides.
func (e *egress) card(to netip.Addr) uint32 {
	e.mu.RLock()
	bind := e.bind
	e.mu.RUnlock()
	if !bind || !to.IsValid() || to.IsLoopback() || to.IsUnspecified() {
		return 0
	}
	return e.cards.to(to.Unmap())
}

func (e *egress) control(to netip.Addr) func(network, address string, c syscall.RawConn) error {
	card := e.card(to)
	if card == 0 {
		e.mu.RLock()
		tunnel := e.tunnel
		e.mu.RUnlock()
		if !tunnel || to.IsLoopback() {
			return nil
		}
		return func(string, string, syscall.RawConn) error { return errNoNetwork }
	}
	return func(_, _ string, c syscall.RawConn) error {
		var failed error
		if err := c.Control(func(fd uintptr) { failed = bindSocket(fd, card, to.Is6()) }); err != nil {
			return err
		}
		return failed
	}
}

// source is the address that our sockets have to use; not valid: any.
func (e *egress) source(to netip.Addr) netip.Addr {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if to.Is4() && e.bind4.IsValid() && !to.IsLoopback() {
		return e.bind4
	}
	return netip.Addr{}
}

func (e *egress) netDialer(to netip.Addr) *net.Dialer {
	return &net.Dialer{Timeout: dialTimeout, Control: e.control(to)}
}

func (e *egress) find(ctx context.Context, to uni.Target) ([]netip.Addr, error) {
	if !to.IsDomain() {
		return []netip.Addr{to.IP}, nil
	}
	list, err := e.names(ctx, to.Host)
	if err == nil && len(list) == 0 {
		err = errors.New("no address")
	}
	if err != nil {
		return nil, &net.DNSError{Err: err.Error(), Name: to.Host}
	}
	return mixed(list), nil
}

// mixed puts addresses of both kinds one after another: if one kind does not work here, the second try already has the other.
func mixed(list []netip.Addr) (out []netip.Addr) {
	var same, other []netip.Addr
	for _, a := range list {
		if a.Is4() == list[0].Is4() {
			same = append(same, a)
		} else {
			other = append(other, a)
		}
	}
	for i := range max(len(same), len(other)) {
		if i < len(same) {
			out = append(out, same[i])
		}
		if i < len(other) {
			out = append(out, other[i])
		}
	}
	return out[:min(len(out), mostTries)]
}

func (e *egress) one(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	d := e.netDialer(to.Addr())
	if from := e.source(to.Addr()); from.IsValid() {
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(from, 0))
	}
	return d.DialContext(ctx, "tcp", to.String())
}

// DialTCP takes the first address that answers.
func (e *egress) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	list, err := e.find(ctx, to)
	if err != nil {
		return nil, err
	}
	c, err := e.any(ctx, list, to.Port)
	return watchedConnOf(ctx, c, err)
}

func (e *egress) any(ctx context.Context, list []netip.Addr, port uint16) (net.Conn, error) {
	if len(list) == 1 {
		return e.one(ctx, netip.AddrPortFrom(list[0], port))
	}
	type result struct {
		c   net.Conn
		err error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result)
	begin := func(a netip.Addr) {
		go func() {
			c, err := e.one(ctx, netip.AddrPortFrom(a, port))
			select {
			case results <- result{c, err}:
			case <-ctx.Done():
				if c != nil {
					_ = c.Close()
				}
			}
		}()
	}
	begin(list[0])
	next, waiting := 1, 1
	late := time.NewTicker(nextFamily)
	defer late.Stop()
	var errs []error
	for waiting > 0 {
		select {
		case r := <-results:
			waiting--
			if r.err == nil {
				return r.c, nil
			}
			errs = append(errs, r.err)
			if next < len(list) {
				begin(list[next])
				next++
				waiting++
			}
		case <-late.C:
			if next < len(list) {
				begin(list[next])
				next++
				waiting++
			}
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
	return nil, errors.Join(errs...)
}

// ListenUDP opens a socket of the kind of the first peer. A peer with a name is one address for as long as the socket lives.
func (e *egress) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	list, err := e.find(ctx, first)
	if err != nil {
		return nil, err
	}
	to := list[0]
	network, at := "udp6", "[::]:0"
	if to.Is4() {
		network, at = "udp4", "0.0.0.0:0"
	}
	if from := e.source(to); from.IsValid() {
		at = netip.AddrPortFrom(from, 0).String()
	}
	d := &uni.Direct{Listen: net.ListenConfig{Control: e.control(to)}, Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == first.Host {
			return list[:1], nil
		}
		found, err := e.names(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, a := range found { // the socket is of one kind
			if a.Is4() == to.Is4() {
				return []netip.Addr{a}, nil
			}
		}
		return nil, errors.New("no address of the right kind for " + host)
	}}
	pc, err := d.ListenOn(ctx, network, at)
	if err != nil {
		return nil, err
	}
	if s, ok := pc.(uni.Socket); ok {
		if raw, _, err := s.Socket(uni.Target{IP: to, Port: first.Port}); err == nil {
			return watchedPacketsOf(ctx, pc, raw.LocalAddr()), nil
		}
	}
	return pc, nil
}
