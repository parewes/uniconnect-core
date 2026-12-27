package adaptive

import (
	"context"
	"testing"

	"github.com/florianl/go-nfqueue/v2"
	"github.com/sagernet/nftables"
	"golang.org/x/sys/unix"

	"github.com/parewes/uniconnect-core/v2/internal/nettest"
)

// this machine — a router with the box — the site.
func newPlace(t *testing.T) *place {
	t.Helper()
	nettest.New(t)
	return &place{four: nettest.Four, six: nettest.Six, tcp: 443, quic: 443, inside: nettest.Inside, box: routerBox}
}

func routerBox() (Wire, error) {
	ns, err := nettest.Router()
	if err != nil {
		return nil, err
	}
	w := &queue{next: make(chan caught), four: -1, six: -1}
	w.ctx, w.cancel = context.WithCancel(context.Background())
	if w.q, err = nfqueue.Open(&nfqueue.Config{NfQueue: nettest.Queue, NetNS: ns, MaxPacketLen: 0xffff, MaxQueueLen: 4096, Copymode: nfqueue.NfQnlCopyPacket, AfFamily: unix.AF_UNSPEC}); err != nil {
		return nil, err
	}
	return w, w.q.RegisterWithErrorFunc(w.ctx, w.receive, func(error) int {
		if w.ctx.Err() != nil {
			return 1
		}
		return 0
	})
}

// Our rules have to go with the wire.
func TestRealRules(t *testing.T) {
	r := newReal(t)
	there := func() bool {
		c, err := nftables.New()
		if err != nil {
			t.Fatal(err)
		}
		list, err := c.ListTables()
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range list {
			if x.Name == tableName {
				return true
			}
		}
		return false
	}
	if !there() {
		t.Error("there are no rules")
	}
	_ = r.wire.Close()
	if there() {
		t.Error("the rules are still there")
	}
}
