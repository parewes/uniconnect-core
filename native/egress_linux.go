package native

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const canRoute = true

// systemRoutes is the table of the system; ours is another one, see tun_routes_linux.go.
func systemRoutes() (out []cardRoute, err error) {
	rib, err := syscall.NetlinkRIB(unix.RTM_GETROUTE, unix.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	list, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, err
	}
	for i := range list {
		m := &list[i]
		if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg || m.Data[7] != unix.RTN_UNICAST {
			continue
		}
		attributes, err := syscall.ParseNetlinkRouteAttr(m)
		if err != nil {
			continue
		}
		at := netip.IPv4Unspecified()
		if m.Data[0] == unix.AF_INET6 {
			at = netip.IPv6Unspecified()
		} else if m.Data[0] != unix.AF_INET {
			continue
		}
		r, table := cardRoute{}, uint32(m.Data[4])
		for _, a := range attributes {
			switch {
			case a.Attr.Type == unix.RTA_DST:
				if x, ok := netip.AddrFromSlice(a.Value); ok {
					at = x
				}
			case a.Attr.Type == unix.RTA_TABLE && len(a.Value) >= 4:
				table = binary.NativeEndian.Uint32(a.Value)
			case a.Attr.Type == unix.RTA_OIF && len(a.Value) >= 4:
				r.card = binary.NativeEndian.Uint32(a.Value)
			case a.Attr.Type == unix.RTA_PRIORITY && len(a.Value) >= 4:
				r.metric = binary.NativeEndian.Uint32(a.Value)
			case a.Attr.Type == unix.RTA_MULTIPATH && len(a.Value) >= 8 && r.card == 0: // rtnexthop: length, flags, hops, card
				r.card = binary.NativeEndian.Uint32(a.Value[4:])
			}
		}
		if r.to = netip.PrefixFrom(at, int(m.Data[1])); table == unix.RT_TABLE_MAIN && r.card != 0 && r.to.IsValid() {
			out = append(out, r)
		}
	}
	return out, nil
}

// withoutHardware: a tunnel, whoever has made it.
func withoutHardware(i *net.Interface) bool {
	b, err := os.ReadFile("/sys/class/net/" + i.Name + "/type")
	return err == nil && strings.TrimSpace(string(b)) == "65534" // ARPHRD_NONE
}

func bindSocket(fd uintptr, card uint32, _ bool) error {
	// The mark is for the rules of our tunnel. Who has no rights for it has no tunnel either.
	_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, markOwn)
	i, err := net.InterfaceByIndex(int(card))
	if err != nil {
		return err
	}
	if err := unix.BindToDevice(int(fd), i.Name); err != nil && !errors.Is(err, unix.EPERM) { // before 5.7 only root might do it
		return err
	}
	return nil
}
