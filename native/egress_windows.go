package native

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const canRoute = true

// cards knows which network card leads where, as if there were no tunnels like ours.
type cards struct {
	mu     sync.Mutex
	routes []cardRoute
	loaded time.Time
	stale  atomic.Bool
	watch  *winipcfg.RouteChangeCallback
}

type cardRoute struct {
	to     netip.Prefix
	card   uint32
	luid   winipcfg.LUID
	metric uint32
}

const routesEvery = 30 * time.Second // if Windows does not say that they have changed

func (c *cards) init() {
	c.stale.Store(true)
	c.watch, _ = winipcfg.RegisterRouteChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) { c.stale.Store(true) })
}

func (c *cards) stop() {
	if c.watch != nil {
		_ = c.watch.Unregister()
	}
}

// tunnelOf says whether a card is a tunnel of a core: ours, or of the one before.
func tunnelOf(description string) bool {
	return strings.HasPrefix(description, tunnelType+" ") || strings.HasPrefix(description, "sing-tun ")
}

func (c *cards) table() []cardRoute {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.stale.Swap(false) && time.Since(c.loaded) < routesEvery {
		return c.routes
	}
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return c.routes
	}
	type card struct {
		use, virtual bool
		metric       [2]uint32
	}
	seen := map[winipcfg.LUID]*card{}
	var out []cardRoute
	for i := range rows {
		r := &rows[i]
		x := seen[r.InterfaceLUID]
		if x == nil {
			x = &card{}
			seen[r.InterfaceLUID] = x
			if info, err := r.InterfaceLUID.Interface(); err == nil {
				x.use = info.OperStatus == winipcfg.IfOperStatusUp && info.Type != winipcfg.IfTypeSoftwareLoopback && !tunnelOf(info.Description())
				x.virtual = info.Type == winipcfg.IfTypePropVirtual
			}
			for k, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
				if row, err := r.InterfaceLUID.IPInterface(family); err == nil {
					x.metric[k] = row.Metric
				}
			}
		}
		to := r.DestinationPrefix.Prefix()
		if !x.use || !to.IsValid() || to.Bits() <= 1 && x.virtual { // the VPN of somebody else that wants everything: past it
			continue
		}
		family := 0
		if to.Addr().Is6() {
			family = 1
		}
		out = append(out, cardRoute{to: to, card: r.InterfaceIndex, luid: r.InterfaceLUID, metric: r.Metric + x.metric[family]})
	}
	slices.SortStableFunc(out, func(a, b cardRoute) int { return cmp.Or(b.to.Bits()-a.to.Bits(), cmp.Compare(a.metric, b.metric)) })
	c.routes, c.loaded = out, time.Now()
	return out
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

const unicastIF = 31 // IP_UNICAST_IF and IPV6_UNICAST_IF

func bindSocket(fd uintptr, card uint32, six bool) error {
	if six {
		return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, unicastIF, int(card))
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], card) // only this one wants the order of the network
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, unicastIF, int(binary.NativeEndian.Uint32(b[:])))
}

// network says what this machine is connected to; empty: to nothing.
func (e *egress) network() string {
	r := e.cards.main()
	if r == nil {
		return ""
	}
	i, err := net.InterfaceByIndex(int(r.card))
	if err != nil {
		return ""
	}
	out := fmt.Sprint(r.card)
	list, _ := i.Addrs()
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil { // IPv6 changes by itself
			out += " " + n.String()
		}
	}
	return out
}
