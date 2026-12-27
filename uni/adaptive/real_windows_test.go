package adaptive

import (
	"net/netip"
	"os"
	"testing"
)

// Everything inside of this machine: our wire comes first, the box after it.
func newPlace(t *testing.T) *place {
	t.Helper()
	dir := os.Getenv("WINDIVERT_DIR")
	if err := checkDriver(dir); err != nil {
		t.Fatal(err)
	}
	return &place{four: netip.MustParseAddr("127.0.0.1"), tcp: 8443, quic: 443, inside: func(f func() error) error { return f() },
		wire: WireOptions{Driver: dir, Loopback: true},
		box: func() (Wire, error) {
			return openDivert(dir, "outbound and loopback and (tcp.DstPort == 8443 or udp.DstPort == 443)", 0, 0)
		}}
}
