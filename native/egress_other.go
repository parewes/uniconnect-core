//go:build !windows && !linux && !darwin

package native

import "net/netip"

// Here the core does not make routes, so nothing of ours leads into its own tunnel.
const canRoute = false

type cards struct{}

func (*cards) init()                {}
func (*cards) stop()                {}
func (*cards) to(netip.Addr) uint32 { return 0 }

func bindSocket(uintptr, uint32, bool) error { return nil }

func (e *egress) network() string { return addressOut() }
