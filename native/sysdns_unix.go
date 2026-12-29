//go:build !windows

package native

import (
	"net/netip"
	"os"
	"strconv"

	mdns "github.com/miekg/dns"
)

const resolvConf = "/etc/resolv.conf"

// systemServers: on a router that is dnsmasq, which knows the names of the local network and of /etc/hosts too.
func systemServers() (out []netip.AddrPort) {
	if _, err := os.Stat(resolvConf); err != nil {
		return []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 53)}
	}
	cfg, err := mdns.ClientConfigFromFile(resolvConf)
	if err != nil {
		return nil
	}
	port, err := strconv.ParseUint(cfg.Port, 10, 16)
	if err != nil {
		port = 53
	}
	for _, s := range cfg.Servers {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.AddrPortFrom(a, uint16(port)))
		}
	}
	if len(out) == 0 {
		out = append(out, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 53))
	}
	return
}
