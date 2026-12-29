package native

import (
	"net/netip"
	"slices"
	"sync"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

var systemCards = sync.OnceValue(func() *cards {
	c := &cards{}
	c.init()
	return c
})

// systemServers are the DNS servers of the card that leads to the internet, not those of our tunnel.
func systemServers() (out []netip.AddrPort) {
	r := systemCards().main()
	if r == nil {
		return nil
	}
	list, err := dnsOf(r.luid)
	if err != nil {
		return nil
	}
	fake := netip.MustParsePrefix("fec0::/10") // what Windows says when there is none
	for _, a := range list {
		if a = a.Unmap(); a.IsValid() && !a.IsUnspecified() && !fake.Contains(a) {
			if p := netip.AddrPortFrom(a, 53); !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return
}

func dnsOf(luid winipcfg.LUID) ([]netip.Addr, error) {
	list, err := luid.DNS()
	if err == windows.ERROR_NOT_FOUND {
		return nil, nil
	}
	return list, err
}
