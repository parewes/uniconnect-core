//go:build !windows && !linux && !darwin

package native

import "net/netip"

func forTunnel(netip.Addr) bool { return false }

func systemServers() []netip.AddrPort {
	if list, err := serversIn(resolvConf); err == nil && len(list) > 0 {
		return list
	}
	return []netip.AddrPort{localServer}
}
