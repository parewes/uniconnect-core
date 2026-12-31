package native

import (
	"net/netip"
	"slices"
)

// except divides all into the fewest networks that have nothing of out in them.
func except(all netip.Prefix, out []netip.Prefix) []netip.Prefix {
	inside := out[:0:0]
	for _, p := range out {
		if p.Addr().Is4() != all.Addr().Is4() || !p.Overlaps(all) {
			continue
		}
		if p.Bits() <= all.Bits() {
			return nil
		}
		inside = append(inside, p)
	}
	if len(inside) == 0 {
		return []netip.Prefix{all}
	}
	bits := all.Bits() + 1
	b := all.Masked().Addr().AsSlice()
	low := netip.PrefixFrom(all.Masked().Addr(), bits)
	b[(bits-1)/8] |= 0x80 >> ((bits - 1) % 8)
	half, _ := netip.AddrFromSlice(b)
	return slices.Concat(except(low, inside), except(netip.PrefixFrom(half, bits), inside))
}

func families(list []netip.Prefix) (four, six []netip.Prefix) {
	for _, p := range list {
		if p.Addr().Is4() {
			four = append(four, p)
		} else {
			six = append(six, p)
		}
	}
	return
}
