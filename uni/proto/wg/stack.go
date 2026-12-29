package wg

// The IP side of the tunnel: a gVisor network stack instead of a network adapter, so a WireGuard server is an outbound
// like any other and needs no rights. Written after device_stack.go of sing-wireguard (GPL-3.0).

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"

	"github.com/metacubex/wireguard-go/tun"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/icmp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
)

const nic tcpip.NICID = 1

type netstack struct {
	stack  *stack.Stack
	mtu    int
	events chan tun.Event
	out    chan *stack.PacketBuffer // from the stack into the tunnel
	done   chan struct{}
	once   sync.Once
	v4, v6 netip.Addr

	mu  sync.RWMutex
	in  stack.NetworkDispatcher
	end func()
}

var (
	_ tun.Device         = (*netstack)(nil)
	_ stack.LinkEndpoint = (*link)(nil)
)

func stackError(e tcpip.Error) error { return errors.New(e.String()) }

func newStack(addresses []netip.Prefix, mtu int) (*netstack, error) {
	n := &netstack{mtu: mtu, events: make(chan tun.Event, 1), out: make(chan *stack.PacketBuffer, 256), done: make(chan struct{})}
	n.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true,
	})
	if e := n.stack.CreateNIC(nic, (*link)(n)); e != nil {
		return nil, stackError(e)
	}
	for _, p := range addresses {
		a := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFromSlice(p.Addr().AsSlice()), PrefixLen: p.Bits()}}
		if p.Addr().Is4() {
			n.v4 = p.Addr()
		} else {
			n.v6, a.Protocol = p.Addr(), ipv6.ProtocolNumber
		}
		if e := n.stack.AddProtocolAddress(nic, a, stack.AddressProperties{}); e != nil {
			return nil, stackError(e)
		}
	}
	sack, cubic := tcpip.TCPSACKEnabled(true), tcpip.CongestionControlOption("cubic")
	n.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	n.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &cubic)
	if runtime.GOOS == "windows" { // its clock is too coarse for RACK: downloads stand still, see native/netstack.go
		none := tcpip.TCPRecovery(0)
		n.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &none)
	}
	n.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nic})
	n.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nic})
	n.events <- tun.EventUp
	return n, nil
}

// ends are both sides of a connection to a peer: the source must be of the same IP version.
func (n *netstack) ends(to netip.AddrPort) (local, remote tcpip.FullAddress, version tcpip.NetworkProtocolNumber, err error) {
	source := n.v4
	version = ipv4.ProtocolNumber
	if to.Addr().Is6() {
		source, version = n.v6, ipv6.ProtocolNumber
	}
	if !source.IsValid() {
		return local, remote, version, errors.New("wireguard: the tunnel has no address of this IP version for " + to.String())
	}
	local = tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFromSlice(source.AsSlice())}
	remote = tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFromSlice(to.Addr().AsSlice()), Port: to.Port()}
	return
}

func (n *netstack) dialTCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	local, remote, version, err := n.ends(to)
	if err != nil {
		return nil, err
	}
	c, err := gonet.DialTCPWithBind(ctx, n.stack, local, remote, version)
	if err != nil {
		return nil, err // not c: a nil pointer in an interface is not nil
	}
	return c, nil
}

func (n *netstack) listenUDP(to netip.AddrPort) (net.PacketConn, error) {
	local, _, version, err := n.ends(to)
	if err != nil {
		return nil, err
	}
	c, err := gonet.DialUDP(n.stack, &local, nil, version)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// ---------- the device WireGuard reads from and writes to ----------

func (n *netstack) File() *os.File           { return nil }
func (n *netstack) MTU() (int, error)        { return n.mtu, nil }
func (n *netstack) Name() (string, error)    { return "uniconnect", nil }
func (n *netstack) Events() <-chan tun.Event { return n.events }
func (n *netstack) BatchSize() int           { return 1 }

func (n *netstack) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-n.done:
		return 0, os.ErrClosed
	case p := <-n.out:
		defer p.DecRef()
		size := 0
		for _, s := range p.AsSlices() {
			size += copy(bufs[0][offset+size:], s)
		}
		sizes[0] = size
		return 1, nil
	}
}

func (n *netstack) Write(bufs [][]byte, offset int) (int, error) {
	n.mu.RLock()
	in := n.in
	n.mu.RUnlock()
	if in == nil {
		return 0, os.ErrClosed
	}
	for i, b := range bufs {
		b = b[offset:]
		if len(b) == 0 {
			continue
		}
		var version tcpip.NetworkProtocolNumber
		switch header.IPVersion(b) {
		case header.IPv4Version:
			version = ipv4.ProtocolNumber
		case header.IPv6Version:
			version = ipv6.ProtocolNumber
		default:
			continue
		}
		select {
		case <-n.done:
			return i, os.ErrClosed
		default:
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		in.DeliverNetworkPacket(version, p)
		p.DecRef()
	}
	return len(bufs), nil
}

func (n *netstack) Close() error {
	n.once.Do(func() {
		close(n.done)
		close(n.events)
		n.stack.Close()
		for _, e := range n.stack.CleanupEndpoints() {
			e.Abort()
		}
		n.stack.Wait()
	})
	return nil
}

// link is the other face of the same object: the network card of the stack.
type link netstack

func (l *link) MTU() uint32                      { return uint32(l.mtu) }
func (l *link) SetMTU(uint32)                    {}
func (l *link) MaxHeaderLength() uint16          { return 0 }
func (l *link) LinkAddress() tcpip.LinkAddress   { return "" }
func (l *link) SetLinkAddress(tcpip.LinkAddress) {}
func (l *link) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityRXChecksumOffload
}
func (l *link) Wait()                                   {}
func (l *link) ARPHardwareType() header.ARPHardwareType { return header.ARPHardwareNone }
func (l *link) AddHeader(*stack.PacketBuffer)           {}
func (l *link) ParseHeader(*stack.PacketBuffer) bool    { return true }
func (l *link) Close()                                  {}

func (l *link) SetOnCloseAction(f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.end = f
}

func (l *link) Attach(d stack.NetworkDispatcher) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.in = d
}

func (l *link) IsAttached() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.in != nil
}

func (l *link) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	for i, p := range list.AsSlice() {
		p.IncRef()
		select {
		case <-l.done:
			p.DecRef()
			return i, &tcpip.ErrClosedForSend{}
		case l.out <- p:
		}
	}
	return list.Len(), nil
}
