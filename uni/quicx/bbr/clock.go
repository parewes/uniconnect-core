// From Xray-core (transport/internet/hysteria/congestion/bbr, MPL-2.0), which has it from Hysteria (MIT) and that from
// quic-go and Chromium (BSD). Kept as is, only the import paths are changed.

package bbr

import "github.com/apernet/quic-go/monotime"

// A Clock returns the current time
type Clock interface {
	Now() monotime.Time
}

// DefaultClock implements the Clock interface using the Go stdlib clock.
type DefaultClock struct{}

var _ Clock = DefaultClock{}

// Now gets the current time
func (DefaultClock) Now() monotime.Time {
	return monotime.Now()
}
