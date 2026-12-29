package ipnet

// A gVisor network stack instead of a network card, as in uni/proto/wg/stack.go: a VPN server is an outbound like any other
// and needs no rights.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"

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
	out    chan *stack.PacketBuffer // from the stack into the tunnel
	done   chan struct{}
	once   sync.Once
	v4, v6 netip.Addr
	buf    []byte // of read

	mu  sync.RWMutex
	in  stack.NetworkDispatcher
	end func()
}

func stackError(e tcpip.Error) error { return errors.New(e.String()) }

func newStack(addresses []netip.Prefix, mtu int) (*netstack, error) {
	n := &netstack{mtu: mtu, out: make(chan *stack.PacketBuffer, 256), done: make(chan struct{})}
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
			if n.v4.IsValid() {
				continue
			}
			n.v4 = p.Addr()
		} else {
			if n.v6.IsValid() {
				continue
			}
			n.v6, a.Protocol = p.Addr(), ipv6.ProtocolNumber
		}
		if e := n.stack.AddProtocolAddress(nic, a, stack.AddressProperties{}); e != nil {
			n.stack.Close()
			return nil, stackError(e)
		}
	}
	sack, cubic := tcpip.TCPSACKEnabled(true), tcpip.CongestionControlOption("cubic")
	n.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	n.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &cubic)
	if runtime.GOOS == "windows" { // its clock is too coarse for RACK, see native/netstack.go
		none := tcpip.TCPRecovery(0)
		n.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &none)
	}
	n.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nic})
	n.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nic})
	return n, nil
}

func (n *netstack) ends(to netip.AddrPort) (local, remote tcpip.FullAddress, version tcpip.NetworkProtocolNumber, err error) {
	source := n.v4
	version = ipv4.ProtocolNumber
	if to.Addr().Is6() {
		source, version = n.v6, ipv6.ProtocolNumber
	}
	if !source.IsValid() {
		return local, remote, version, errors.New("the tunnel has no address of this IP version for " + to.String())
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

// read waits for the next packet of the stack; nil: it is closed. The slice is good until the next call.
func (n *netstack) read() []byte {
	select {
	case <-n.done:
		return nil
	case p := <-n.out:
		defer p.DecRef()
		n.buf = n.buf[:0]
		for _, s := range p.AsSlices() {
			n.buf = append(n.buf, s...)
		}
		return n.buf
	}
}

func (n *netstack) write(b []byte) {
	n.mu.RLock()
	in := n.in
	n.mu.RUnlock()
	if in == nil || len(b) == 0 {
		return
	}
	var version tcpip.NetworkProtocolNumber
	switch header.IPVersion(b) {
	case header.IPv4Version:
		version = ipv4.ProtocolNumber
	case header.IPv6Version:
		version = ipv6.ProtocolNumber
	default:
		return
	}
	select {
	case <-n.done:
		return
	default:
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(slices.Clone(b))})
	in.DeliverNetworkPacket(version, p)
	p.DecRef()
}

func (n *netstack) close() {
	n.once.Do(func() {
		close(n.done)
		n.stack.Close()
		for _, e := range n.stack.CleanupEndpoints() {
			e.Abort()
		}
		n.stack.Wait()
	})
}

// link is the other face of the same object: the network card of the stack.
type link netstack

var _ stack.LinkEndpoint = (*link)(nil)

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
