package adaptive

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// Everything inside of this machine: our wire comes first, the box after it.
func newPlace(t *testing.T) *place {
	t.Helper()
	dir := os.Getenv("WINDIVERT_DIR")
	if err := DriverHere(dir); err != nil {
		t.Fatal(err)
	}
	return &place{four: netip.MustParseAddr("127.0.0.1"), tcp: 8443, quic: 443, inside: func(f func() error) error { return f() },
		wire: WireOptions{Driver: dir, Loopback: true},
		box: func() (Wire, error) {
			return openDivert(dir, "outbound and loopback and (tcp.DstPort == 8443 or udp.DstPort == 443)", 0, 0)
		}}
}

// Packets inside of a machine are never cut or counted by a network card. So once every strategy goes to a real site that
// nobody blocks here: it has to open as always.
func TestRealOutside(t *testing.T) {
	if os.Getenv("UNICONNECT_WIRE") == "" {
		t.Skip("only on a machine made for tests")
	}
	w, err := OpenWire(WireOptions{Driver: os.Getenv("WINDIVERT_DIR")})
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine()
	done := make(chan struct{})
	go func() { defer close(done); _ = e.Run(w) }()
	defer func() { _ = w.Close(); <-done }()
	p := &Prober{Direct: &uni.Direct{}}
	try := func(how *Strategy) error {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		ctx, stop := context.WithCancelCause(ctx)
		defer stop(nil)
		var port uint16
		err := p.Try(ctx, Web, "https://www.microsoft.com/", func(n string, local uint16) {
			port = local
			e.test(n, local, "svc", how, func() { stop(errUnfit) })
		})
		e.Forget("tcp", port)
		if err != nil && context.Cause(ctx) == errUnfit {
			return errUnfit
		}
		return err
	}
	if err := try(nil); err != nil {
		t.Skip("the site does not open from here at all: ", err)
	}
	var bad []string
	for i := range tcpStrategies {
		s := &tcpStrategies[i]
		err := try(s)
		t.Logf("REAL outside %-14s %v", s.ID, err)
		if err != nil && err != errUnfit {
			bad = append(bad, s.ID)
		}
	}
	if len(bad) > 0 {
		t.Errorf("these spoil the connection: %s", strings.Join(bad, ", "))
	}
}
