//go:build linux || darwin || windows

package native

import "net/netip"

func (c *cards) find(to netip.Addr) *cardRoute {
	list := c.table()
	for i := range list {
		if list[i].to.Contains(to) {
			return &list[i]
		}
	}
	return nil
}

func (c *cards) to(a netip.Addr) uint32 {
	if r := c.find(a.WithZone("")); r != nil {
		return r.card
	}
	return 0
}

// main is the card that leads to the internet. A route to one site alone says nothing about it.
func (c *cards) main() *cardRoute {
	list := c.table()
	for _, x := range []struct {
		to   netip.Addr
		bits int
	}{{netip.AddrFrom4([4]byte{1, 1, 1, 1}), 1}, {netip.MustParseAddr("2606:4700:4700::1111"), 3}} {
		for i := range list {
			if list[i].to.Bits() <= x.bits && list[i].to.Contains(x.to) {
				return &list[i]
			}
		}
	}
	return nil
}
