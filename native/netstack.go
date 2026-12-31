package native

import (
	"errors"
	"io"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/checksum"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"
)

// device is a tunnel interface.
type device interface {
	// read returns the next IP packet. It is good until the next call.
	read() ([]byte, error)
	// write sends an IP packet made of parts. gso says how the system has to cut it, if it is longer than the MTU.
	write(parts [][]byte, gso stack.GSO, head int) error
	// offload: the system cuts long TCP packets and counts checksums itself.
	offload() bool
	io.Closer
}

const (
	nic         tcpip.NICID = 1
	mostHalf                = 256 // connections that are just being opened
	mostSegment             = 32 << 10

	// Memory for one connection between the router and the program: they are a millisecond or two apart.
	usualWindow = 128 << 10
	mostWindow  = 512 << 10
)

// netstack turns the packets of a tunnel interface into connections: every address is ours, whoever is called there.
type netstack struct {
	c     *Core
	tag   string
	dev   device
	mtu   uint32
	stack *stack.Stack

	mu   sync.RWMutex
	in   stack.NetworkDispatcher
	done chan struct{} // the reader has ended
	once sync.Once
}

func stackError(e tcpip.Error) error { return errors.New(e.String()) }

func newNetstack(dev device, mtu int, c *Core, tag string) (*netstack, error) {
	n := &netstack{c: c, tag: tag, dev: dev, mtu: uint32(mtu), done: make(chan struct{})}
	n.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if e := n.stack.CreateNIC(nic, (*link)(n)); e != nil {
		return nil, stackError(e)
	}
	for _, e := range []tcpip.Error{n.stack.SetPromiscuousMode(nic, true), n.stack.SetSpoofing(nic, true)} {
		if e != nil {
			return nil, stackError(e)
		}
	}
	n.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}, {Destination: header.IPv6EmptySubnet, NIC: nic}})
	sack, cubic, adapt := tcpip.TCPSACKEnabled(true), tcpip.CongestionControlOption("cubic"), tcpip.TCPModerateReceiveBufferOption(true)
	receive := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: usualWindow, Max: mostWindow}
	send := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: usualWindow, Max: mostWindow}
	wait := tcpip.TCPTimeWaitTimeoutOption(10 * time.Second)
	for _, o := range []tcpip.SettableTransportProtocolOption{&sack, &cubic, &adapt, &receive, &send, &wait} {
		if e := n.stack.SetTransportProtocolOption(tcp.ProtocolNumber, o); e != nil {
			return nil, stackError(e)
		}
	}
	if err := noRACK(n.stack); err != nil {
		return nil, err
	}
	n.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(n.stack, 0, mostHalf, n.accept).HandlePacket)
	n.stack.SetTransportProtocolHandler(udp.ProtocolNumber, n.packet)
	return n, nil
}

// noRACK: the clock of Windows is too coarse for this way to notice lost packets. It takes packets for lost that are only on their
// way, and a download stands still (github.com/tailscale/tailscale/issues/9707).
func noRACK(s *stack.Stack) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	none := tcpip.TCPRecovery(0)
	if e := s.SetTransportProtocolOption(tcp.ProtocolNumber, &none); e != nil {
		return stackError(e)
	}
	return nil
}

func (n *netstack) start() { go n.read() }

func (n *netstack) read() {
	defer close(n.done)
	for {
		p, err := n.dev.read()
		if err != nil {
			if n.c.ctx.Err() == nil {
				n.c.log.err("the tunnel interface: ", err)
			}
			return
		}
		var version tcpip.NetworkProtocolNumber
		switch header.IPVersion(p) {
		case header.IPv4Version:
			version = ipv4.ProtocolNumber
		case header.IPv6Version:
			version = ipv6.ProtocolNumber
		default:
			continue
		}
		if isPing(p) { // the stack would answer for the whole internet
			continue
		}
		n.mu.RLock()
		in := n.in
		n.mu.RUnlock()
		if in == nil {
			return
		}
		if id, ok := calls(p); ok {
			n.forget(version, id)
		}
		b := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
		in.DeliverNetworkPacket(version, b)
		b.DecRef()
	}
}

// calls: p opens a TCP connection (SYN alone).
func calls(p []byte) (id stack.TransportEndpointID, ok bool) {
	var t header.TCP
	switch header.IPVersion(p) {
	case header.IPv4Version:
		h := header.IPv4(p)
		if len(p) < header.IPv4MinimumSize || h.Protocol() != uint8(header.TCPProtocolNumber) || h.FragmentOffset() != 0 || len(p) < int(h.HeaderLength())+header.TCPMinimumSize {
			return
		}
		t, id.LocalAddress, id.RemoteAddress = header.TCP(p[h.HeaderLength():]), h.DestinationAddress(), h.SourceAddress()
	case header.IPv6Version:
		h := header.IPv6(p)
		if len(p) < header.IPv6MinimumSize+header.TCPMinimumSize || p[6] != uint8(header.TCPProtocolNumber) {
			return
		}
		t, id.LocalAddress, id.RemoteAddress = header.TCP(p[header.IPv6MinimumSize:]), h.DestinationAddress(), h.SourceAddress()
	default:
		return
	}
	id.LocalPort, id.RemotePort = t.DestinationPort(), t.SourcePort()
	return id, t.Flags()&(header.TCPFlagSyn|header.TCPFlagAck|header.TCPFlagRst) == header.TCPFlagSyn
}

// forget ends the connection that was here before a new one with the same ports. The system has given the port away, so for it the
// old one is over. The stack still waits for late packets of it (TIME-WAIT) and would throw the call away without a word: a program
// that opens thousands of connections would see some of them hang for seconds.
func (n *netstack) forget(version tcpip.NetworkProtocolNumber, id stack.TransportEndpointID) {
	old, ok := n.stack.FindTransportEndpoint(version, tcp.ProtocolNumber, id, nic).(*tcp.Endpoint)
	if !ok {
		return
	}
	switch old.EndpointState() {
	case tcp.StateTimeWait, tcp.StateFinWait1, tcp.StateFinWait2, tcp.StateCloseWait, tcp.StateClosing, tcp.StateLastAck:
		old.Abort()
	}
}

func isPing(p []byte) bool {
	switch header.IPVersion(p) {
	case header.IPv4Version:
		h := header.IPv4(p)
		return len(p) > header.IPv4MinimumSize && h.Protocol() == uint8(header.ICMPv4ProtocolNumber) &&
			len(p) > int(h.HeaderLength()) && p[h.HeaderLength()] == byte(header.ICMPv4Echo)
	case header.IPv6Version:
		return len(p) > header.IPv6MinimumSize && p[6] == byte(header.ICMPv6ProtocolNumber) && p[header.IPv6MinimumSize] == byte(header.ICMPv6EchoRequest)
	}
	return false
}

// close removes the interface: it is there only as long as it is open.
func (n *netstack) close() {
	n.once.Do(func() {
		_ = n.dev.Close()
		n.stack.Close()
		for _, e := range n.stack.CleanupEndpoints() {
			e.Abort()
		}
		select {
		case <-n.done:
		case <-time.After(3 * time.Second):
		}
	})
}

func address(a tcpip.Address, port uint16) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return netip.AddrPortFrom(ip.Unmap(), port)
}

// ---------- TCP ----------

// stackConn is a connection of the stack.
type stackConn struct {
	*gonet.TCPConn
	ep tcpip.Endpoint
}

func (c *stackConn) Abort() {
	c.ep.Abort()
	_ = c.TCPConn.Close()
}

func (n *netstack) accept(r *tcp.ForwarderRequest) {
	id := r.ID()
	var q waiter.Queue
	ep, e := r.CreateEndpoint(&q)
	r.Complete(e != nil)
	if e != nil {
		return
	}
	// A phone that has left the Wi-Fi does not say so.
	ep.SocketOptions().SetKeepAlive(true)
	idle, every := tcpip.KeepaliveIdleOption(2*time.Minute), tcpip.KeepaliveIntervalOption(20*time.Second)
	_ = ep.SetSockOpt(&idle)
	_ = ep.SetSockOpt(&every)
	_ = ep.SetSockOptInt(tcpip.KeepaliveCountOption, 5)
	n.c.handle(arrival{client: &stackConn{gonet.NewTCPConn(&q, ep), ep}, to: address(id.LocalAddress, id.LocalPort), from: address(id.RemoteAddress, id.RemotePort), inbound: n.tag, kind: "tun"})
}

// ---------- UDP ----------

func (n *netstack) packet(id stack.TransportEndpointID, p *stack.PacketBuffer) bool {
	h := header.UDP(p.TransportHeader().Slice())
	data := p.Data().AsRange().ToSlice()
	if len(h) < header.UDPMinimumSize || int(h.Length()) < header.UDPMinimumSize {
		return true
	}
	data = data[:min(len(data), int(h.Length())-header.UDPMinimumSize)]
	from, to := address(id.RemoteAddress, id.RemotePort), address(id.LocalAddress, id.LocalPort)
	if to.Port() == 53 && isQuestion(data) && n.c.state.Load().policy.hijacks() {
		n.c.ask(data, n.tag, from, func(out []byte) { n.reply(out, to, from) })
		return true
	}
	if to.Addr().IsMulticast() || to.Addr() == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return true // it is for the neighbours on a cable, and here is none: programs send the same to the real network too
	}
	n.c.udp.handle(data, socketOf{from: from, inbound: n.tag, kind: "tun", reply: n.reply, refuse: n.refuse}, to)
	return true
}

// mostQuoted is how much of a refused packet goes back: the whole answer fits into every link (RFC 1812, 4.3.2.3).
const mostQuoted = 548 - header.IPv4MinimumSize - header.UDPMinimumSize

// refuse says that nobody listens at to: a browser whose QUIC is refused takes TCP at once instead of waiting. data is what the
// program has sent: the answer has the packet inside, that is how the system finds the program.
func (n *netstack) refuse(from, to netip.AddrPort, data []byte) {
	if from.Addr().Is4() != to.Addr().Is4() {
		return
	}
	src, dst := tcpip.AddrFromSlice(from.Addr().AsSlice()), tcpip.AddrFromSlice(to.Addr().AsSlice())
	size := uint16(header.UDPMinimumSize + len(data))
	udp := make(header.UDP, header.UDPMinimumSize)
	udp.Encode(&header.UDPFields{SrcPort: from.Port(), DstPort: to.Port(), Length: size})
	udp.SetChecksum(^udp.CalculateChecksum(checksum.Checksum(data, header.PseudoHeaderChecksum(header.UDPProtocolNumber, src, dst, size))))
	quoted := data[:min(len(data), mostQuoted)]
	if from.Addr().Is4() {
		const heads = header.IPv4MinimumSize + header.ICMPv4MinimumSize + header.IPv4MinimumSize + header.UDPMinimumSize
		b := make([]byte, heads, heads+len(quoted))
		b = append(b, quoted...)
		head4(b, dst, src, len(b), header.ICMPv4ProtocolNumber)
		icmp := header.ICMPv4(b[header.IPv4MinimumSize:])
		icmp.SetType(header.ICMPv4DstUnreachable)
		icmp.SetCode(header.ICMPv4PortUnreachable)
		inner := icmp[header.ICMPv4MinimumSize:]
		head4(inner, src, dst, header.IPv4MinimumSize+int(size), header.UDPProtocolNumber)
		copy(inner[header.IPv4MinimumSize:], udp)
		icmp.SetChecksum(^checksum.Checksum(icmp, 0))
		_ = n.dev.write([][]byte{b}, stack.GSO{}, 0)
		return
	}
	const heads = header.IPv6MinimumSize + header.ICMPv6DstUnreachableMinimumSize + header.IPv6MinimumSize + header.UDPMinimumSize
	b := make([]byte, heads, heads+len(quoted))
	b = append(b, quoted...)
	head6(b, dst, src, len(b)-header.IPv6MinimumSize, header.ICMPv6ProtocolNumber)
	icmp := header.ICMPv6(b[header.IPv6MinimumSize:])
	icmp.SetType(header.ICMPv6DstUnreachable)
	icmp.SetCode(header.ICMPv6PortUnreachable)
	inner := b[header.IPv6MinimumSize+header.ICMPv6DstUnreachableMinimumSize:]
	head6(inner, src, dst, int(size), header.UDPProtocolNumber)
	copy(inner[header.IPv6MinimumSize:], udp)
	icmp.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{Header: icmp, Src: dst, Dst: src}))
	_ = n.dev.write([][]byte{b}, stack.GSO{}, 0)
}

func head4(b []byte, from, to tcpip.Address, size int, protocol tcpip.TransportProtocolNumber) {
	h := header.IPv4(b)
	h.Encode(&header.IPv4Fields{TotalLength: uint16(size), TTL: 128, Protocol: uint8(protocol), SrcAddr: from, DstAddr: to})
	h.SetChecksum(^h.CalculateChecksum())
}

func head6(b []byte, from, to tcpip.Address, size int, protocol tcpip.TransportProtocolNumber) {
	header.IPv6(b).Encode(&header.IPv6Fields{PayloadLength: uint16(size), TransportProtocol: protocol, HopLimit: 128, SrcAddr: from, DstAddr: to})
}

// reply sends a packet to a program, as if it came from the address from.
func (n *netstack) reply(data []byte, from, to netip.AddrPort) {
	if from.Addr().Is4() != to.Addr().Is4() || len(data) > 0xffff-header.UDPMinimumSize-header.IPv6MinimumSize {
		return
	}
	version := ipv4.ProtocolNumber
	if to.Addr().Is6() {
		version = ipv6.ProtocolNumber
	}
	r, e := n.stack.FindRoute(nic, tcpip.AddrFromSlice(from.Addr().AsSlice()), tcpip.AddrFromSlice(to.Addr().AsSlice()), version, false)
	if e != nil {
		n.c.log.debug("a packet from ", from, " to ", to, " is lost: ", e)
		return
	}
	defer r.Release()
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.UDPMinimumSize + int(r.MaxHeaderLength()),
		Payload:            buffer.MakeWithData(data),
	})
	defer p.DecRef()
	size := uint16(header.UDPMinimumSize + len(data))
	h := header.UDP(p.TransportHeader().Push(header.UDPMinimumSize))
	p.TransportProtocolNumber = header.UDPProtocolNumber
	h.Encode(&header.UDPFields{SrcPort: from.Port(), DstPort: to.Port(), Length: size})
	sum := ^h.CalculateChecksum(checksum.Checksum(data, r.PseudoHeaderChecksum(header.UDPProtocolNumber, size)))
	if sum == 0 { // zero would mean that there is none
		sum = 0xffff
	}
	h.SetChecksum(sum)
	if e := r.WritePacket(stack.NetworkHeaderParams{Protocol: header.UDPProtocolNumber, TTL: 64}, p); e != nil {
		n.c.log.debug("a packet from ", from, " to ", to, " is lost: ", e)
	}
}

// ---------- the network card of the stack ----------

// link is the other face of the same object.
type link netstack

var (
	_ stack.LinkEndpoint = (*link)(nil)
	_ stack.GSOEndpoint  = (*link)(nil)
)

func (l *link) MTU() uint32                      { return l.mtu }
func (l *link) SetMTU(uint32)                    {}
func (l *link) MaxHeaderLength() uint16          { return 0 }
func (l *link) LinkAddress() tcpip.LinkAddress   { return "" }
func (l *link) SetLinkAddress(tcpip.LinkAddress) {}
func (l *link) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityRXChecksumOffload // the packets come from this machine, which has looked at them
}
func (l *link) Wait()                                   {}
func (l *link) ARPHardwareType() header.ARPHardwareType { return header.ARPHardwareNone }
func (l *link) AddHeader(*stack.PacketBuffer)           {}
func (l *link) ParseHeader(*stack.PacketBuffer) bool    { return true }
func (l *link) Close()                                  {}
func (l *link) SetOnCloseAction(func())                 {}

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

func (l *link) GSOMaxSize() uint32 { return mostSegment }

func (l *link) SupportedGSO() stack.SupportedGSO {
	if l.dev.offload() {
		return stack.HostGSOSupported
	}
	return stack.GSONotSupported
}

func (l *link) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	for i, p := range list.AsSlice() {
		if err := l.dev.write(p.AsSlices(), p.GSOOptions, p.HeaderSize()); err != nil {
			return i, &tcpip.ErrClosedForSend{}
		}
	}
	return list.Len(), nil
}
