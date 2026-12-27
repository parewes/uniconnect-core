// Package mieru is the client of mieru. The protocol itself is the library of its authors
// (https://github.com/enfein/mieru, GPL-3.0); here it is given the network of the engine.
package mieru

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/enfein/mieru/v3/apis/client"
	"github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/apis/trafficpattern"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/quicx"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

type Config struct {
	Server   uni.Target // the port may be 0 if there is a range
	Ports    string     // "2000-3000"
	UDP      bool       // the server listens to UDP, not to TCP
	Username string
	Password string
	// Multiplexing: MULTIPLEXING_OFF, _LOW (as if it is empty), _MIDDLE, _HIGH.
	Multiplexing string
	// Handshake: HANDSHAKE_STANDARD or HANDSHAKE_NO_WAIT.
	Handshake string
	Pattern   string // of the traffic, base64, as "mieru" exports it
}

type mieru struct {
	c   Config
	via uni.Dialer

	mu     sync.Mutex
	cfg    *client.ClientConfig
	run    client.Client
	closed bool
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	m := &mieru{c: c, via: via}
	bind := &pb.PortBinding{Protocol: pb.TransportProtocol_TCP.Enum()}
	if c.UDP {
		bind.Protocol = pb.TransportProtocol_UDP.Enum()
	}
	if c.Ports != "" {
		bind.PortRange = proto.String(c.Ports)
	} else {
		bind.Port = proto.Int32(int32(c.Server.Port))
	}
	// the library needs an address; whatever it dials, the connection goes to the server of the config
	p := &pb.ClientProfile{ProfileName: proto.String("uni"), User: &pb.User{Name: proto.String(c.Username), Password: proto.String(c.Password)},
		Servers: []*pb.ServerEndpoint{{IpAddress: proto.String("192.0.2.1"), PortBindings: []*pb.PortBinding{bind}}}}
	if c.Multiplexing != "" {
		v, ok := pb.MultiplexingLevel_value[strings.ToUpper(c.Multiplexing)]
		if !ok {
			return nil, fmt.Errorf("mieru: unknown multiplexing %q", c.Multiplexing)
		}
		p.Multiplexing = &pb.MultiplexingConfig{Level: pb.MultiplexingLevel(v).Enum()}
	}
	if c.Handshake != "" {
		v, ok := pb.HandshakeMode_value[strings.ToUpper(c.Handshake)]
		if !ok {
			return nil, fmt.Errorf("mieru: unknown handshake %q", c.Handshake)
		}
		p.HandshakeMode = pb.HandshakeMode(v).Enum()
	}
	if c.Pattern != "" {
		x, err := trafficpattern.Decode(c.Pattern)
		if err == nil {
			err = trafficpattern.Validate(x)
		}
		if err != nil {
			return nil, fmt.Errorf("mieru: traffic pattern: %w", err)
		}
		p.TrafficPattern = x
	}
	m.cfg = &client.ClientConfig{Profile: p, Dialer: network{m}, PacketDialer: network{m}, Resolver: common.NilDNSResolver{}, DNSConfig: &common.ClientDNSConfig{BypassDialerDNS: true}}
	if err := client.NewClient().Store(m.cfg); err != nil { // finds the mistakes
		return nil, fmt.Errorf("mieru: %w", err)
	}
	return m, nil
}

// network is how the library reaches the server.
type network struct{ m *mieru }

func (n network) server(address string) (uni.Target, error) {
	_, s, err := net.SplitHostPort(address)
	if err != nil {
		return uni.Target{}, err
	}
	port, err := strconv.ParseUint(s, 10, 16)
	to := n.m.c.Server
	to.Port = uint16(port)
	return to, err
}

func (n network) DialContext(ctx context.Context, _, address string) (net.Conn, error) {
	to, err := n.server(address)
	if err != nil {
		return nil, err
	}
	return n.m.via.DialTCP(ctx, to)
}

func (n network) ListenPacket(ctx context.Context, _, _, address string) (net.PacketConn, error) {
	to, err := n.server(address)
	if err != nil {
		return nil, err
	}
	pc, err := n.m.via.ListenUDP(ctx, to)
	if err != nil {
		return nil, err
	}
	return quicx.Socket(pc, to, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: int(to.Port)}), nil
}

func (m *mieru) client() (client.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, net.ErrClosed
	}
	if m.run == nil {
		c := client.NewClient()
		if err := c.Store(m.cfg); err != nil {
			return nil, err
		}
		if err := c.Start(); err != nil {
			return nil, fmt.Errorf("mieru: %w", err)
		}
		m.run = c
	}
	return m.run, nil
}

func (m *mieru) dial(ctx context.Context, network string, to uni.Target) (net.Conn, error) {
	c, err := m.client()
	if err != nil {
		return nil, err
	}
	a := model.NetAddrSpec{Net: network, AddrSpec: model.AddrSpec{FQDN: to.Host, Port: int(to.Port)}}
	if !to.IsDomain() {
		a.IP = to.IP.AsSlice()
	}
	x, err := c.DialContext(ctx, a)
	if err != nil {
		if x != nil {
			_ = x.Close()
		}
		return nil, fmt.Errorf("mieru: %w", err)
	}
	return x, nil
}

func (m *mieru) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	c, err := m.dial(ctx, "tcp", to)
	if err != nil {
		return nil, err
	}
	return conn{c}, nil
}

func (m *mieru) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	c, err := m.dial(ctx, "udp", first)
	if err != nil {
		return nil, err
	}
	return &packets{c: c}, nil
}

// Reset drops the connections to the server, the next use opens new ones.
func (m *mieru) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.run != nil {
		_ = m.run.Stop()
		m.run = nil
	}
}

func (m *mieru) Close() error {
	m.Reset()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}

// conn: the library says "closed pipe" where others say that nothing more will come.
type conn struct{ net.Conn }

func (c conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, io.ErrClosedPipe) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = io.EOF
	}
	return n, err
}

// packets are in a stream: 0, size, the packet of SOCKS5, 255.
type packets struct {
	c  net.Conn
	mu sync.Mutex
}

func (p *packets) WriteTo(b []byte, to uni.Target) (int, error) {
	out, err := wire.AppendHostPort([]byte{0, 0, 0, 0, 0, 0}, wire.Socks, to)
	if err != nil {
		return 0, err
	}
	out = append(append(out, b...), 0xff)
	if len(out)-4 > 0xffff {
		return 0, errors.New("mieru: the packet is too long")
	}
	binary.BigEndian.PutUint16(out[1:], uint16(len(out)-4))
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.c.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *packets) ReadFrom(b []byte) (int, uni.Target, error) {
	for {
		var h [3]byte
		if _, err := io.ReadFull(p.c, h[:]); err != nil {
			return 0, uni.Target{}, err
		}
		x := make([]byte, int(binary.BigEndian.Uint16(h[1:]))+1)
		if _, err := io.ReadFull(p.c, x); err != nil {
			return 0, uni.Target{}, err
		}
		if h[0] != 0 || x[len(x)-1] != 0xff {
			return 0, uni.Target{}, errors.New("mieru: bad packet")
		}
		if x = x[:len(x)-1]; len(x) < 3 || x[2] != 0 {
			continue
		}
		r := bytes.NewReader(x[3:])
		from, err := wire.ReadHostPort(r, wire.Socks)
		if err != nil {
			continue
		}
		return copy(b, x[len(x)-r.Len():]), from, nil
	}
}

func (p *packets) SetReadDeadline(t time.Time) error { return p.c.SetReadDeadline(t) }
func (p *packets) Close() error                      { return p.c.Close() }
