//go:build !windows && !linux

package native

import "net/netip"

const (
	findsPrograms = false
	alwaysFinds   = false
)

func (c *Core) programOf(string, netip.AddrPort, netip.AddrPort) (string, uint32) { return "", 0 }

// longPath: only Windows has two names for a file.
func longPath(p string) string { return p }
