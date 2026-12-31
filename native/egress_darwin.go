package native

import (
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const canRoute = true

// systemRoutes is the table of the system. Our tunnel is in it too: cards leaves it out.
func systemRoutes() (out []cardRoute, err error) {
	rib, err := route.FetchRIB(unix.AF_UNSPEC, unix.NET_RT_DUMP, 0)
	if err != nil {
		return nil, err
	}
	list, err := route.ParseRIB(unix.NET_RT_DUMP, rib)
	if err != nil {
		return nil, err
	}
	for _, m := range list {
		r, ok := m.(*route.RouteMessage)
		if !ok || r.Flags&unix.RTF_UP == 0 || r.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE|unix.RTF_WASCLONED) != 0 || len(r.Addrs) <= unix.RTAX_NETMASK {
			continue // the system notes every address that somebody has talked to (WASCLONED): those come from the other routes
		}
		var to netip.Addr
		var mask []byte
		switch a := r.Addrs[unix.RTAX_DST].(type) {
		case *route.Inet4Addr:
			to = netip.AddrFrom4(a.IP)
			if n, ok := r.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr); ok {
				mask = n.IP[:]
			}
		case *route.Inet6Addr:
			to = netip.AddrFrom16(a.IP)
			if n, ok := r.Addrs[unix.RTAX_NETMASK].(*route.Inet6Addr); ok {
				mask = n.IP[:]
			}
		default:
			continue
		}
		bits := 0
		if mask != nil {
			bits, _ = net.IPMask(mask).Size()
		} else if r.Flags&unix.RTF_HOST != 0 {
			bits = to.BitLen()
		} else if !to.IsUnspecified() {
			continue
		}
		x := cardRoute{to: netip.PrefixFrom(to, bits), card: uint32(r.Index)}
		if r.Flags&unix.RTF_IFSCOPE != 0 { // only for who has asked for this very card: a second network
			x.metric = 1
		}
		if x.card != 0 && x.to.IsValid() {
			out = append(out, x)
		}
	}
	return out, nil
}

// withoutHardware: a tunnel, whoever has made it.
func withoutHardware(i *net.Interface) bool {
	return strings.HasPrefix(i.Name, "utun") || strings.HasPrefix(i.Name, "ipsec") || strings.HasPrefix(i.Name, "ppp")
}

func bindSocket(fd uintptr, card uint32, six bool) error {
	if six {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, int(card))
	}
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, int(card))
}
