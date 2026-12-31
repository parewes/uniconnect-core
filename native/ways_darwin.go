package native

import (
	"net"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// A socket that is bound to a network card finds its way in macOS only by routes that are made for that very card ("scoped"). For the
// card that everything goes through anyway the system does not make one. As long as our tunnel has more exact routes than the
// default one, such a socket would hear that there is no network. So we make this route ourselves.

type way struct {
	six           bool
	gateway, card string
}

func (w way) args(what string) []string {
	kind := "-inet"
	if w.six {
		kind = "-inet6"
	}
	return []string{"-n", what, kind, "default", w.gateway, "-ifscope", w.card}
}

// waysOut are the default routes of real cards that have no such twin.
func waysOut() (out []way) {
	rib, err := route.FetchRIB(unix.AF_UNSPEC, unix.NET_RT_DUMP, 0)
	if err != nil {
		return nil
	}
	list, err := route.ParseRIB(unix.NET_RT_DUMP, rib)
	if err != nil {
		return nil
	}
	var there []way
	for _, m := range list {
		r, ok := m.(*route.RouteMessage)
		if !ok || r.Flags&unix.RTF_UP == 0 || len(r.Addrs) <= unix.RTAX_NETMASK {
			continue
		}
		w := way{}
		switch to := r.Addrs[unix.RTAX_DST].(type) {
		case *route.Inet4Addr:
			if n, ok := r.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr); to.IP != [4]byte{} || ok && n.IP != [4]byte{} {
				continue
			}
		case *route.Inet6Addr:
			if n, ok := r.Addrs[unix.RTAX_NETMASK].(*route.Inet6Addr); to.IP != [16]byte{} || ok && n.IP != [16]byte{} {
				continue
			}
			w.six = true
		default:
			continue
		}
		i, err := net.InterfaceByIndex(r.Index)
		if err != nil || withoutHardware(i) || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		w.card = i.Name
		switch g := r.Addrs[unix.RTAX_GATEWAY].(type) {
		case *route.Inet4Addr:
			w.gateway = netip.AddrFrom4(g.IP).String()
		case *route.Inet6Addr:
			a := netip.AddrFrom16(g.IP)
			if w.gateway = a.String(); a.IsLinkLocalUnicast() {
				w.gateway = a.WithZone(i.Name).String()
			}
		default:
			continue
		}
		if r.Flags&unix.RTF_IFSCOPE != 0 {
			there = append(there, w)
		} else {
			out = append(out, w)
		}
	}
	return slices.DeleteFunc(out, func(w way) bool {
		return slices.ContainsFunc(there, func(x way) bool { return x.six == w.six && x.card == w.card })
	})
}

const waysEvery = 2 * time.Second // the network may be another one at any moment

func (r *routesOf) keepWays(l *logger) {
	for {
		for _, w := range waysOut() {
			if err := command("/sbin/route", w.args("add")...); err != nil {
				l.warn("the way of ", w.card, ": ", err)
				continue
			}
			r.ways = append(slices.DeleteFunc(r.ways, func(x way) bool { return x.card == w.card && x.six == w.six }), w)
		}
		if r.first != nil {
			close(r.first)
			r.first = nil
		}
		select {
		case <-r.stop:
			for _, w := range r.ways {
				_ = command("/sbin/route", w.args("delete")...)
			}
			close(r.done)
			return
		case <-time.After(waysEvery):
		}
	}
}
