//go:build !windows && !linux

package adaptive

import "errors"

var errSystem = errors.New("adaptive: packets can be changed only on Windows and Linux")

func OpenWire(WireOptions) (Wire, error) { return nil, errSystem }

func DriverHere(string) error { return errSystem }
