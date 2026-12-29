package uniout

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// fake is an engine that counts what is done to it.
type fake struct {
	closed bool
	dials  int
	fail   bool
}

func (f *fake) DialTCP(context.Context, uni.Target) (net.Conn, error) {
	if f.dials++; f.fail {
		return nil, errors.New("no")
	}
	c, _ := net.Pipe()
	return c, nil
}
func (f *fake) ListenUDP(context.Context, uni.Target) (uni.PacketConn, error) {
	return nil, uni.ErrNoUDP
}
func (f *fake) Close() error { f.closed = true; return nil }

// fakeSession can also start anew without forgetting what it knows.
type fakeSession struct {
	fake
	resets int
}

func (f *fakeSession) Reset() { f.resets++ }

func newFake(build func() uni.Outbound) *Outbound {
	return &Outbound{Adapter: outbound.NewAdapter("vless", "t", []string{"tcp"}, nil), logger: log.NewNOPFactory().NewLogger(""),
		build: func() (uni.Outbound, error) { return build(), nil }, via: &via{}}
}

func dial(t *testing.T, h *Outbound) net.Conn {
	t.Helper()
	c, err := h.DialContext(context.Background(), "tcp", M.ParseSocksaddr("example.com:80"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestIdle(t *testing.T) {
	var made []*fake
	h := newFake(func() uni.Outbound { made = append(made, &fake{}); return made[len(made)-1] })
	a := dial(t, h)
	b := dial(t, h)
	h.SetKeepIdleConnections(false)
	_ = a.Close()
	_ = a.Close() // counted once
	if made[0].closed {
		t.Fatal("closed under a connection that is still open")
	}
	_ = b.Close()
	if !made[0].closed {
		t.Fatal("nobody uses the server, but it is still connected")
	}
	c := dial(t, h)
	if len(made) != 2 {
		t.Fatal("not opened anew")
	}
	h.SetKeepIdleConnections(true)
	_ = c.Close()
	if made[1].closed {
		t.Fatal("the server is in use, its connections must stay")
	}
	h.CloseIdleConnections()
	if !made[1].closed {
		t.Fatal("idle connections were to be closed")
	}
}

func TestFailedDialIsNotCounted(t *testing.T) {
	f := &fake{fail: true}
	h := newFake(func() uni.Outbound { return f })
	h.SetKeepIdleConnections(false)
	if _, err := h.DialContext(context.Background(), "tcp", M.ParseSocksaddr("example.com:80")); err == nil {
		t.Fatal("connected")
	}
	if !f.closed {
		t.Fatal("the failed connection still counts as open")
	}
}

func TestInterfaceUpdated(t *testing.T) {
	f := &fakeSession{}
	h := newFake(func() uni.Outbound { return f })
	c := dial(t, h)
	h.InterfaceUpdated(context.Background())
	if f.resets != 1 || f.closed {
		t.Fatalf("resets %d, closed %v: it can start anew and must be asked to", f.resets, f.closed)
	}
	_ = c.Close()

	var made []*fake
	h = newFake(func() uni.Outbound { made = append(made, &fake{}); return made[len(made)-1] })
	c = dial(t, h)
	h.InterfaceUpdated(context.Background())
	if !made[0].closed {
		t.Fatal("the connections through the old network were kept")
	}
	h.SetKeepIdleConnections(false)
	dial(t, h)
	_ = c.Close() // of the first instance: the second is in use
	if len(made) != 2 || made[1].closed {
		t.Fatal("an old connection has closed the new instance")
	}
}

func TestClosed(t *testing.T) {
	f := &fake{}
	h := newFake(func() uni.Outbound { return f })
	dial(t, h)
	_ = h.close()
	if !f.closed {
		t.Fatal("not closed")
	}
	if _, err := h.DialContext(context.Background(), "tcp", M.ParseSocksaddr("example.com:80")); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

// A protocol without half-closing closes everything: the server must learn that the program has left.
func TestCloseWrite(t *testing.T) {
	h := newFake(func() uni.Outbound { return &fake{} })
	c := dial(t, h)
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("x")); err == nil {
		t.Fatal("still open")
	}
}
