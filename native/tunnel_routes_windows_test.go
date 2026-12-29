//go:build tunnel

package native

import (
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// ofTunnel lists the routes that lead into our own tunnel.
func (*cards) ofTunnel(luid winipcfg.LUID) (out []string, err error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return nil, err
	}
	for i := range rows {
		if rows[i].InterfaceLUID == luid && rows[i].NextHop.Addr().IsUnspecified() && rows[i].Protocol == winipcfg.RouteProtocolNetMgmt {
			out = append(out, rows[i].DestinationPrefix.Prefix().String())
		}
	}
	return
}
