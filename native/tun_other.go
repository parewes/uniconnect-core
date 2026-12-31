//go:build !linux && !windows && !darwin

package native

import (
	"errors"
	"io"
)

const (
	mostInterfaceName = 15
	mostMTU           = 65535
)

var errNoTunnel = errors.New("there is no tunnel interface for this system; the proxies work")

func openTUN(*tunOptions, string, *logger) (device, error) { return nil, errNoTunnel }

func route_(*tunOptions, device, *logger) (io.Closer, error) { return nil, errNoTunnel }
