package wg

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/metacubex/wireguard-go/conn"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// endpoint is the address of a peer. It may be a name: the socket below resolves it.
type endpoint uni.Target

func (e endpoint) ClearSrc()           {}
func (e endpoint) SrcToString() string { return "" }
func (e endpoint) DstToString() string { return uni.Target(e).String() }
func (e endpoint) DstToBytes() []byte  { return []byte(uni.Target(e).String()) }
func (e endpoint) DstIP() netip.Addr   { return e.IP }
func (e endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// bind is the UDP side of the tunnel: a socket of any Dialer, opened when it is needed and again after an error.
type bind struct {
	via      uni.Dialer
	first    uni.Target
	single   bool // one peer: an answer is from it whatever address it shows
	reserved map[uni.Target][3]byte
	zero     bool // plain WireGuard: clear the reserved bytes of what comes in

	mu   sync.Mutex
	pc   uni.PacketConn
	open bool
	stop chan struct{}
}

const retryPause = time.Second

func (b *bind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	b.open, b.stop = true, make(chan struct{})
	return []conn.ReceiveFunc{b.receive}, 0, nil
}

func (b *bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.open {
		return nil
	}
	b.open = false
	close(b.stop)
	if b.pc != nil {
		_ = b.pc.Close()
		b.pc = nil
	}
	return nil
}

func (b *bind) socket() (uni.PacketConn, chan struct{}, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.open {
		return nil, b.stop, net.ErrClosed
	}
	if b.pc != nil {
		return b.pc, b.stop, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pc, err := b.via.ListenUDP(ctx, b.first)
	if err != nil {
		return nil, b.stop, err
	}
	b.pc = pc
	return pc, b.stop, nil
}

func (b *bind) drop(pc uni.PacketConn) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pc == pc {
		b.pc = nil
	}
	_ = pc.Close()
}

// receive returns an error only when the bind is closed: any other would stop the device for good.
func (b *bind) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	pc, stop, err := b.socket()
	n := 0
	var from uni.Target
	if err == nil {
		if n, from, err = pc.ReadFrom(packets[0]); err != nil {
			b.drop(pc)
		}
	}
	if err != nil {
		select {
		case <-stop:
			return 0, net.ErrClosed
		case <-time.After(retryPause):
			return 0, nil
		}
	}
	if b.zero && n > 3 {
		packets[0][1], packets[0][2], packets[0][3] = 0, 0, 0
	}
	if b.single {
		from = b.first
	}
	sizes[0], eps[0] = n, endpoint(from)
	return 1, nil
}

func (b *bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	to := uni.Target(e)
	pc, _, err := b.socket()
	if err != nil {
		return err
	}
	reserved, has := b.reserved[to]
	for _, p := range bufs {
		if has && len(p) > 3 {
			copy(p[1:4], reserved[:])
		}
		if _, err := pc.WriteTo(p, to); err != nil {
			b.drop(pc)
			return err
		}
	}
	return nil
}

func (b *bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	t, err := uni.ParseTarget(s)
	return endpoint(t), err
}

func (b *bind) SetMark(uint32) error { return nil }
func (b *bind) BatchSize() int       { return 1 }
