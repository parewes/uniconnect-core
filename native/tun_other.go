//go:build !linux && !windows

package native

import (
	"errors"
	"io"
)

const (
	mostInterfaceName = 15
	mostMTU           = 65535
)

var errNoTunnel = errors.New("the tunnel interface is only in Windows and Linux so far; the proxies work")

func openTUN(*tunOptions, string, *logger) (device, error) { return nil, errNoTunnel }

func route_(*tunOptions, device, *logger) (io.Closer, error) { return nil, errNoTunnel }
