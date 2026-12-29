// Package uni is the UniConnect engine: every protocol is implemented once, on top of one TLS layer, one
// set of transports and one pair of interfaces. It does not import sing-box, Xray-core or mihomo.
//
// A protocol is an Outbound: it turns "connect me to this target" into traffic to its server. It reaches the
// server through a Dialer, and since every Outbound is a Dialer too, any protocol can run over any other
// (a chain of servers, a DNS tunnel, the "unblock" layer).
package uni

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Target is where a connection goes: a domain name or an IP address, and a port.
type Target struct {
	Host string     // domain name; empty when IP is set
	IP   netip.Addr // unmapped address
	Port uint16
}

// NewTarget accepts a domain name or an IP address (with or without brackets).
func NewTarget(host string, port uint16) Target {
	host = strings.Trim(host, "[]")
	if ip, err := netip.ParseAddr(host); err == nil {
		return Target{IP: ip.Unmap(), Port: port}
	}
	return Target{Host: host, Port: port}
}

// ParseTarget parses "host:port".
func ParseTarget(s string) (Target, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return Target{}, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return Target{}, err
	}
	return NewTarget(host, uint16(n)), nil
}

func (t Target) IsDomain() bool { return t.Host != "" }
func (t Target) IsValid() bool  { return t.Host != "" || t.IP.IsValid() }

// Name is the host part: the domain, or the address as text without brackets.
func (t Target) Name() string {
	if t.Host != "" {
		return t.Host
	}
	return t.IP.String()
}

func (t Target) String() string { return net.JoinHostPort(t.Name(), strconv.Itoa(int(t.Port))) }

// Network makes a Target usable as a net.Addr.
func (t Target) Network() string { return "uni" }

// Dialer opens connections: directly from this machine, or through a server.
type Dialer interface {
	// DialTCP opens a stream. ctx limits only the dialing: the connection outlives it.
	DialTCP(ctx context.Context, to Target) (net.Conn, error)
	// ListenUDP opens a packet socket. first is where the first packet is going to.
	ListenUDP(ctx context.Context, first Target) (PacketConn, error)
}

// Outbound is a Dialer that goes through a server.
type Outbound interface {
	Dialer
	Close() error
}

// Resetter is an Outbound that keeps connections to its server. Reset drops them, the next use opens new ones; what the
// outbound remembers about the server stays.
type Resetter interface{ Reset() }

// PacketConn is net.PacketConn with Targets: a UDP peer behind a proxy may be known only by its name.
type PacketConn interface {
	ReadFrom(p []byte) (n int, from Target, err error)
	WriteTo(p []byte, to Target) (n int, err error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// Socket is implemented by a PacketConn that is a real socket of this machine. Libraries that can do more with one (send
// many packets in a call) take it from here, together with the address of the peer.
type Socket interface {
	Socket(peer Target) (net.PacketConn, net.Addr, error)
}

// ErrNoUDP is returned by outbounds that carry only TCP.
var ErrNoUDP = errors.New("this outbound does not carry UDP")

// NotHereError: this build of the core does without something that UniConnect Core Full has.
type NotHereError struct {
	What  string
	Where string // empty: in Full
}

func (e *NotHereError) Error() string {
	if e.Where != "" {
		return e.What + " is only in " + e.Where
	}
	return e.What + " is only in UniConnect Core Full"
}

// Direct dials from this machine. Control hooks and the resolver of the host program go into the fields.
type Direct struct {
	Dialer net.Dialer
	Listen net.ListenConfig
	// Lookup resolves names for UDP; nil means the resolver of the system.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

func (d *Direct) DialTCP(ctx context.Context, to Target) (net.Conn, error) {
	return d.Dialer.DialContext(ctx, "tcp", to.String())
}

func (d *Direct) ListenUDP(ctx context.Context, _ Target) (PacketConn, error) {
	return d.ListenOn(ctx, "udp", ":0")
}

// ListenOn opens a socket of a certain kind (udp4, udp6) on a certain address of this machine.
func (d *Direct) ListenOn(ctx context.Context, network, address string) (PacketConn, error) {
	pc, err := d.Listen.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if u, ok := pc.(*net.UDPConn); ok { // the default is small: fast QUIC and WireGuard lose packets in it
		_ = u.SetReadBuffer(udpBuffer)
		_ = u.SetWriteBuffer(udpBuffer)
	}
	return &directPacket{PacketConn: pc, lookup: d.lookup}, nil
}

func (d *Direct) lookup(host string) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var addrs []netip.Addr
	var err error
	if d.Lookup != nil {
		addrs, err = d.Lookup(ctx, host)
	} else {
		addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	if err != nil {
		return netip.Addr{}, err
	}
	if len(addrs) == 0 {
		return netip.Addr{}, errors.New("no address for " + host)
	}
	return addrs[0].Unmap(), nil
}

type directPacket struct {
	net.PacketConn
	lookup func(string) (netip.Addr, error)
	names  map[string]netip.Addr // used by the writer only
}

func (c *directPacket) ReadFrom(p []byte) (int, Target, error) {
	n, from, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		return n, Target{}, err
	}
	if u, ok := from.(*net.UDPAddr); ok {
		a := u.AddrPort()
		return n, Target{IP: a.Addr().Unmap(), Port: a.Port()}, nil
	}
	t, err := ParseTarget(from.String())
	return n, t, err
}

// address resolves a name once per socket. It is called by the writer only.
func (c *directPacket) address(to Target) (*net.UDPAddr, error) {
	ip := to.IP
	if to.IsDomain() {
		var ok bool
		if ip, ok = c.names[to.Host]; !ok {
			var err error
			if ip, err = c.lookup(to.Host); err != nil {
				return nil, err
			}
			if c.names == nil {
				c.names = map[string]netip.Addr{}
			}
			c.names[to.Host] = ip
		}
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, to.Port)), nil
}

func (c *directPacket) WriteTo(p []byte, to Target) (int, error) {
	addr, err := c.address(to)
	if err != nil {
		return 0, err
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *directPacket) Socket(peer Target) (net.PacketConn, net.Addr, error) {
	addr, err := c.address(peer)
	return c.PacketConn, addr, err
}
