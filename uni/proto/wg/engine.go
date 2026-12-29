package wg

import (
	awg3 "github.com/metacubex/amneziawg-go/device"
	awg "github.com/metacubex/amneziawg-go/device_v1"
	"github.com/metacubex/wireguard-go/device"
)

const headerNonce = awg3.HeaderCipherNonceSize

func newEngine(a *Amnezia, n *netstack, b *bind, l *device.Logger) engine {
	if a != nil && a.Version == 3 {
		return awg3.NewDevice(n, b, l, 0)
	}
	return awg.NewDevice(n, b, l, 0)
}
