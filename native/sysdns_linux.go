package native

import (
	"net/netip"
	"os"
	"slices"
)

// systemd-resolved listens at this address and keeps the servers of the network in this file.
const resolvedFile = "/run/systemd/resolve/resolv.conf"

var resolvedServer = netip.AddrFrom4([4]byte{127, 0, 0, 53})

func forTunnel(a netip.Addr) bool { return ofTunnel(a) }

// systemServers: on a router that is dnsmasq, which knows the names of the local network and of /etc/hosts too.
func systemServers() []netip.AddrPort {
	if _, err := os.Stat(resolvConf); err != nil {
		return []netip.AddrPort{localServer}
	}
	list, err := serversIn(resolvConf)
	if err != nil {
		return nil
	}
	// With our tunnel up systemd-resolved asks us, so it is not the one to ask, but the servers behind it.
	if slices.ContainsFunc(list, func(s netip.AddrPort) bool { return s.Addr() == resolvedServer }) {
		if behind, err := serversIn(resolvedFile); err == nil && len(behind) > 0 {
			return behind
		}
	}
	if len(list) == 0 {
		return []netip.AddrPort{localServer}
	}
	return list
}
