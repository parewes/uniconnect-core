package uniout

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// via is how the new engine reaches its servers: the dialer of sing-box with all it takes care of (the real network
// adapter instead of our own TUN, the DNS server for the names of servers, a detour through another outbound).
type via struct {
	dialer N.Dialer
	tag    string
	direct bool // no other outbound in between: a packet socket is a socket of this machine

	mu   sync.Mutex
	open map[*packets]struct{}
}

// NewDialer lets the engine dial through sing-box. direct: no other outbound in between.
func NewDialer(d N.Dialer, tag string, direct bool) uni.Dialer {
	return &via{dialer: d, tag: tag, direct: direct}
}

func (v *via) context(ctx context.Context) context.Context {
	ctx, metadata := adapter.ExtendContext(ctx) // a shared connection is dialed without the context of a request
	metadata.Outbound = v.tag
	return ctx
}

func (v *via) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	c, err := v.dialer.DialContext(v.context(ctx), N.NetworkTCP, socksaddr(to))
	if err != nil {
		return nil, err
	}
	if _, ok := c.(N.WriteCloser); !ok { // sing-box hides it behind wrappers of its own
		if w, ok := N.UnwrapWriter(c).(N.WriteCloser); ok {
			return &halfCloser{Conn: c, w: w}, nil
		}
	}
	return c, nil
}

type halfCloser struct {
	net.Conn
	w N.WriteCloser
}

func (c *halfCloser) CloseWrite() error { return c.w.CloseWrite() }

const udpBuffer = 7 << 20 // as in uni.Direct

func (v *via) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	ctx = v.context(ctx)
	p := &packets{v: v}
	var err error
	if d, ok := v.dialer.(dialer.PacketDialerWithDestination); ok && first.IsDomain() {
		if p.pc, p.ip, err = d.ListenPacketWithDestination(ctx, socksaddr(first)); err == nil {
			p.name, p.ip = first.Host, p.ip.Unmap()
		}
	} else {
		p.pc, err = v.dialer.ListenPacket(ctx, socksaddr(first))
	}
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	if v.open == nil {
		v.open = map[*packets]struct{}{}
	}
	v.open[p] = struct{}{}
	v.mu.Unlock()
	if v.direct {
		if u, ok := common.Cast[*net.UDPConn](p.pc); ok {
			_ = u.SetReadBuffer(udpBuffer)
			_ = u.SetWriteBuffer(udpBuffer)
			return &socket{packets: p, udp: u}, nil
		}
	}
	return p, nil
}

// cut closes the packet sockets, as if the network had done it.
func (v *via) cut() {
	v.mu.Lock()
	open := v.open
	v.open = nil
	v.mu.Unlock()
	for p := range open {
		_ = p.pc.Close()
	}
}

// packets is a packet socket of sing-box.
type packets struct {
	v    *via
	pc   net.PacketConn
	name string // this name has turned out to be this address
	ip   netip.Addr
}

func (p *packets) address(to uni.Target) (net.Addr, error) {
	switch {
	case !to.IsDomain():
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(to.IP, to.Port)), nil
	case p.ip.IsValid() && to.Host == p.name:
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(p.ip, to.Port)), nil
	case p.v.direct:
		return nil, errors.New("no address for " + to.Host)
	}
	return socksaddr(to), nil // the server in between will find it
}

func (p *packets) WriteTo(b []byte, to uni.Target) (int, error) {
	a, err := p.address(to)
	if err != nil {
		return 0, err
	}
	return p.pc.WriteTo(b, a)
}

func (p *packets) ReadFrom(b []byte) (int, uni.Target, error) {
	n, a, err := p.pc.ReadFrom(b)
	if err != nil {
		return n, uni.Target{}, err
	}
	from := target(M.SocksaddrFromNet(a))
	if p.ip.IsValid() && from.IP == p.ip {
		from = uni.Target{Host: p.name, Port: from.Port}
	}
	return n, from, nil
}

func (p *packets) SetReadDeadline(t time.Time) error { return p.pc.SetReadDeadline(t) }

func (p *packets) LocalAddr() net.Addr { return p.pc.LocalAddr() }

func (p *packets) Close() error {
	p.v.mu.Lock()
	delete(p.v.open, p)
	p.v.mu.Unlock()
	return p.pc.Close()
}

// socket is packets on a real UDP socket: QUIC then sends and receives many packets in one call.
type socket struct {
	*packets
	udp *net.UDPConn
}

func (s *socket) Socket(peer uni.Target) (net.PacketConn, net.Addr, error) {
	a, err := s.address(peer)
	return &udpSocket{UDPConn: s.udp, p: s.packets}, a, err
}

// udpSocket is closed through sing-box, which keeps a list of what is open.
type udpSocket struct {
	*net.UDPConn
	p *packets
}

func (u *udpSocket) Close() error { return u.p.Close() }
