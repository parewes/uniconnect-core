//go:build !windows

package native

import (
	"net/netip"
	"strconv"

	mdns "github.com/miekg/dns"
)

const resolvConf = "/etc/resolv.conf"

var localServer = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 53)

// serversIn a file like resolv.conf, but not our own tunnel: asking it would be asking ourselves.
func serversIn(file string) (out []netip.AddrPort, err error) {
	cfg, err := mdns.ClientConfigFromFile(file)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(cfg.Port, 10, 16)
	if err != nil {
		port = 53
	}
	for _, s := range cfg.Servers {
		if a, err := netip.ParseAddr(s); err == nil && !forTunnel(a) {
			out = append(out, netip.AddrPortFrom(a, uint16(port)))
		}
	}
	return out, nil
}
