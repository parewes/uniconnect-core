//go:build linux || darwin

package native

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// cards knows which network card leads where, as if there were no tunnels like ours.
type cards struct {
	mu     sync.Mutex
	routes []cardRoute
	loaded time.Time
}

type cardRoute struct {
	to     netip.Prefix
	card   uint32
	metric uint32
}

const routesEvery = 2 * time.Second // reading them takes less than a millisecond, and a laptop changes its network at any moment

func (*cards) init() {}
func (*cards) stop() {}

// The addresses that UniConnect gives to its tunnels: that is how a core knows the tunnel of another one.
var tunnelNetworks = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("fdfe:dcba:9876::/48")}

func ofTunnel(a netip.Addr) bool {
	return slices.ContainsFunc(tunnelNetworks, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) })
}

func addressesOf(i *net.Interface) (out []netip.Prefix) {
	list, _ := i.Addrs()
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				ones, _ := n.Mask.Size()
				out = append(out, netip.PrefixFrom(ip.Unmap(), ones))
			}
		}
	}
	return
}

func (c *cards) table() []cardRoute {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.loaded) < routesEvery {
		return c.routes
	}
	list, err := systemRoutes()
	if err != nil {
		return c.routes
	}
	type card struct{ use, virtual bool }
	seen := map[uint32]card{}
	c.routes = slices.DeleteFunc(list, func(r cardRoute) bool {
		x, known := seen[r.card]
		if !known {
			if i, err := net.InterfaceByIndex(int(r.card)); err == nil {
				x.use = i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 && !slices.ContainsFunc(addressesOf(i), func(p netip.Prefix) bool { return ofTunnel(p.Addr()) })
				x.virtual = withoutHardware(i)
			}
			seen[r.card] = x
		}
		return !x.use || r.to.Bits() <= 1 && x.virtual // the VPN of somebody else that wants everything: past it
	})
	slices.SortStableFunc(c.routes, func(a, b cardRoute) int { return cmp.Or(b.to.Bits()-a.to.Bits(), cmp.Compare(a.metric, b.metric)) })
	c.loaded = time.Now()
	return c.routes
}

func (c *cards) find(to netip.Addr) *cardRoute {
	list := c.table()
	for i := range list {
		if list[i].to.Contains(to) {
			return &list[i]
		}
	}
	return nil
}

func (c *cards) to(a netip.Addr) uint32 {
	if r := c.find(a.WithZone("")); r != nil {
		return r.card
	}
	return 0
}

// main is the card that leads to the internet.
func (c *cards) main() *cardRoute {
	if r := c.find(netip.AddrFrom4([4]byte{1, 1, 1, 1})); r != nil && r.to.Bits() <= 1 {
		return r
	}
	if r := c.find(netip.MustParseAddr("2606:4700:4700::1111")); r != nil && r.to.Bits() <= 3 {
		return r
	}
	return nil
}

// network says what this machine is connected to; empty: to nothing.
func (e *egress) network() string {
	r := e.cards.main()
	if r == nil {
		return addressOut() // a router may have its default route in a table of its own
	}
	i, err := net.InterfaceByIndex(int(r.card))
	if err != nil {
		return ""
	}
	out := fmt.Sprint(r.card)
	for _, p := range addressesOf(i) {
		if p.Addr().Is4() { // IPv6 changes by itself
			out += " " + p.String()
		}
	}
	return out
}
