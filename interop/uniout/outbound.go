// Package uniout puts the engine of our own (package uni) into the program: a server of the config becomes an outbound
// that runs on it, under the same tag and the same type as before. Rules, groups, DNS and the TUN see no difference.
//
// The old engines stay as the reserve. A server goes to the new one only if every field of it has been understood and
// everything it uses has passed the tests against real servers (see choose.go); otherwise it is created as before.
package uniout

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

var (
	_ adapter.Lifecycle               = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*Outbound)(nil)
	_ adapter.OutboundWithMultiplex   = (*Outbound)(nil)
)

// Outbound is a server on the new engine.
type Outbound struct {
	outbound.Adapter
	logger log.ContextLogger
	build  func() (uni.Outbound, error)
	via    *via
	tunnel bool   // WireGuard: the connections inside outlive a change of the network, only the socket is replaced
	shared bool   // many connections in one
	note   string // what of the server has not been tested; only for servers in the format of our own

	mu     sync.Mutex
	cur    *instance
	idle   bool // nobody refers to this server: do not keep connections to it
	closed bool
}

// Note says what of the server has not been checked against a real one.
func (h *Outbound) Note() string { return h.note }

// instance is the engine's side of the server and how many connections go through it.
type instance struct {
	uni.Outbound
	active int
}

func (h *Outbound) take() (*instance, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, net.ErrClosed
	}
	if h.cur == nil {
		o, err := h.build()
		if err != nil {
			return nil, err
		}
		h.cur = &instance{Outbound: o}
	}
	h.cur.active++
	return h.cur, nil
}

func (h *Outbound) release(i *instance) {
	h.mu.Lock()
	defer h.mu.Unlock()
	i.active--
	if h.idle && i == h.cur {
		h.dropIdle()
	}
}

// drop ends the connections to the server; the next use opens new ones. Under mu.
func (h *Outbound) drop() {
	if h.cur == nil {
		return
	}
	if r, ok := h.cur.Outbound.(uni.Resetter); ok {
		r.Reset()
		return
	}
	_ = h.cur.Close()
	h.cur = nil
}

func (h *Outbound) dropIdle() {
	if h.cur != nil && h.cur.active == 0 && !h.tunnel {
		h.drop()
	}
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(h.close)
	}
	return nil
}

func (h *Outbound) close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	if h.cur == nil {
		return nil
	}
	err := h.cur.Close()
	h.cur = nil
	return err
}

// InterfaceUpdated: the network has changed, what was open is dead.
func (h *Outbound) InterfaceUpdated(context.Context) {
	if h.tunnel {
		h.via.cut()
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.drop()
}

func (h *Outbound) SetKeepIdleConnections(keep bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.idle = !keep
	if h.idle {
		h.dropIdle()
	}
}

func (h *Outbound) CloseIdleConnections() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dropIdle()
}

func (h *Outbound) MultiplexEnabled() bool { return h.shared }

func target(a M.Socksaddr) uni.Target {
	if a.IsFqdn() {
		return uni.NewTarget(a.Fqdn, a.Port)
	}
	return uni.Target{IP: a.Addr.Unmap(), Port: a.Port}
}

func socksaddr(t uni.Target) M.Socksaddr {
	if t.IsDomain() {
		return M.Socksaddr{Fqdn: t.Host, Port: t.Port}
	}
	return M.SocksaddrFrom(t.IP, t.Port)
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
	case N.NetworkUDP:
		pc, err := h.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return &boundPacket{PacketConn: pc, to: destination}, nil
	default:
		return nil, N.ErrUnknownNetwork
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound connection to ", destination)
	i, err := h.take()
	if err != nil {
		return nil, err
	}
	c, err := i.DialTCP(ctx, target(destination))
	if err != nil {
		h.release(i)
		return nil, err
	}
	return &conn{Conn: c, release: sync.OnceFunc(func() { h.release(i) })}, nil
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	i, err := h.take()
	if err != nil {
		return nil, err
	}
	pc, err := i.ListenUDP(ctx, target(destination))
	if err != nil {
		h.release(i)
		return nil, err
	}
	return &packetConn{pc: pc, release: sync.OnceFunc(func() { h.release(i) })}, nil
}

type conn struct {
	net.Conn
	release func()
}

func (c *conn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

// CloseWrite closes everything where the protocol cannot close one half: otherwise the server would never learn that the
// program has left.
func (c *conn) CloseWrite() error {
	if err := wire.CloseWrite(c.Conn); !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	return c.Close()
}

// packetConn is a uni.PacketConn the way sing-box wants it: an address may be a name there too.
type packetConn struct {
	pc      uni.PacketConn
	release func()
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, from, err := c.pc.ReadFrom(p)
	if err != nil {
		return n, nil, err
	}
	a := socksaddr(from)
	if a.IsFqdn() {
		return n, a, nil
	}
	return n, a.UDPAddr(), nil
}

func (c *packetConn) WriteTo(p []byte, to net.Addr) (int, error) {
	return c.pc.WriteTo(p, target(M.SocksaddrFromNet(to)))
}

func (c *packetConn) Close() error {
	defer c.release()
	return c.pc.Close()
}

func (c *packetConn) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4zero} }
func (c *packetConn) SetDeadline(t time.Time) error      { return c.pc.SetReadDeadline(t) }
func (c *packetConn) SetReadDeadline(t time.Time) error  { return c.pc.SetReadDeadline(t) }
func (c *packetConn) SetWriteDeadline(_ time.Time) error { return nil }

// boundPacket is a UDP "connection" to one address.
type boundPacket struct {
	net.PacketConn
	to M.Socksaddr
}

func (b *boundPacket) Read(p []byte) (int, error) {
	n, _, err := b.ReadFrom(p)
	return n, err
}
func (b *boundPacket) Write(p []byte) (int, error) { return b.WriteTo(p, b.to) }
func (b *boundPacket) RemoteAddr() net.Addr        { return b.to }
