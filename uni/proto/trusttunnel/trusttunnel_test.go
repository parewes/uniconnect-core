package trusttunnel

import (
	"context"
	"net/netip"
	"testing"

	"github.com/parewes/uniconnect-core/v2/uni"
)

func TestAddress(t *testing.T) {
	four, six := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	for _, c := range []struct {
		list []netip.Addr
		want netip.Addr
	}{
		{[]netip.Addr{six, four}, four},
		{[]netip.Addr{six, netip.AddrFrom16(four.As16())}, four},
		{[]netip.Addr{six}, six},
	} {
		p := &packets{resolve: func(context.Context, string) ([]netip.Addr, error) { return c.list, nil }}
		if a, err := p.address(uni.NewTarget("example.com", 53)); err != nil || a != c.want {
			t.Errorf("%v: %v %v, want %v", c.list, a, err, c.want)
		}
	}
}
