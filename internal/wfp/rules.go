// Package wfp closes ways around the tunnel with the Windows Filtering Platform. The filters belong to a "dynamic" session:
// Windows removes them itself when the session is closed or the program has ended, so nothing is left after a crash. The
// rules of the Windows firewall are not touched.
//
// The wrappers around WFP (types_*, syscall_*, zsyscall_*) are from WireGuard for Windows, MIT, see
// LICENSE-wireguard-windows.txt.
package wfp

import "net/netip"

// rule is about connections that begin on this machine. The one with the greatest weight decides.
type rule struct {
	name     string
	weight   uint8
	block    bool
	app      string // path of a program
	tunnel   uint64 // LUID of an interface
	loopback bool
	port     uint16 // of the destination
	nets     []netip.Prefix
	only     int // 4, 6: only for this version of IP
}

func nets(list ...string) (out []netip.Prefix) {
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return
}

// The local network of IPv6: the neighbours and how to find them.
var local6 = nets("fe80::/10", "fc00::/7", "ff00::/8")

func strictRules(app string, tunnel uint64, six bool) []rule {
	out := []rule{
		{name: "loopback", weight: 15, loopback: true},
		{name: "VPN core", weight: 15, app: app},
		{name: "the tunnel", weight: 15, tunnel: tunnel},
		{name: "DNS past the tunnel", weight: 14, block: true, port: 53},
	}
	if !six {
		out = append(out, rule{name: "local network", weight: 12, nets: local6, only: 6}, rule{name: "IPv6 past the tunnel", weight: 10, block: true, only: 6})
	}
	return out
}
