//go:build !windows

package native

import (
	"net"
	"net/netip"
)

// Outside of Windows the core does not make routes, so nothing of ours leads into its own tunnel.
const canRoute = false

type cards struct{}

func (*cards) init()                {}
func (*cards) stop()                {}
func (*cards) to(netip.Addr) uint32 { return 0 }

func bindSocket(uintptr, uint32, bool) error { return nil }

// network is the address that this machine would reach the internet from. Nothing is sent.
func (e *egress) network() string {
	look := func(network, to string) string {
		c, err := net.Dial(network, to)
		if err != nil {
			return ""
		}
		defer c.Close()
		host, _, _ := net.SplitHostPort(c.LocalAddr().String())
		return host
	}
	if s := look("udp4", "1.1.1.1:53"); s != "" {
		return s
	}
	return look("udp6", "[2606:4700:4700::1111]:53")
}
