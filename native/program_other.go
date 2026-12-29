//go:build !windows

package native

import "net/netip"

// A router does not see which program of which computer has opened a connection.
const findsPrograms = false

func (c *Core) programOf(string, netip.AddrPort, netip.AddrPort) (string, uint32) { return "", 0 }
