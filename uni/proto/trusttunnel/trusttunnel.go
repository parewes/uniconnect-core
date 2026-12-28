// Package trusttunnel is the client of TrustTunnel, the protocol of AdGuard VPN (https://github.com/TrustTunnel): CONNECT of
// HTTP/2 or HTTP/3, with all packets of UDP in one request.
package trusttunnel

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
)

type Config struct {
	Server     uni.Target
	Username   string
	Password   string
	TLS        tlsx.Config
	QUIC       bool
	BBRProfile string
	// Resolve is for packets to a name: the protocol knows only addresses.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

const (
	app = "uniconnect"
	udp = "_udp2" // instead of a host
)

type client struct {
	c Config
	t *stream.Tunnels
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	if c.Resolve == nil {
		c.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	t, err := stream.NewTunnels(via, c.Server, c.TLS, c.QUIC, c.BBRProfile)
	if err != nil {
		return nil, fmt.Errorf("trusttunnel: %w", err)
	}
	return &client{c, t}, nil
}

func (t *client) connect(ctx context.Context, host, agent string) (net.Conn, error) {
	h := http.Header{}
	h.Set("User-Agent", runtime.GOOS+" "+agent)
	h.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(t.c.Username+":"+t.c.Password)))
	c, _, err := t.t.Connect(ctx, host, h)
	if err != nil {
		return nil, fmt.Errorf("trusttunnel: %w", err)
	}
	return c, nil
}

func (t *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	return t.connect(ctx, to.String(), app)
}

func (t *client) ListenUDP(ctx context.Context, _ uni.Target) (uni.PacketConn, error) {
	c, err := t.connect(ctx, udp, udp)
	if err != nil {
		return nil, err
	}
	return &packets{c: c, resolve: t.c.Resolve}, nil
}

func (t *client) Reset()       { t.t.Reset() }
func (t *client) Close() error { return t.t.Close() }

type packets struct {
	c       net.Conn
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)

	mu    sync.Mutex
	names map[string]netip.Addr
	hosts map[netip.Addr]string // what to call an address that was found for a name; under mu
}

func (p *packets) address(to uni.Target) (netip.Addr, error) {
	if !to.IsDomain() {
		return to.IP, nil
	}
	if a, ok := p.names[to.Host]; ok {
		return a, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	list, err := p.resolve(ctx, to.Host)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(list) == 0 {
		return netip.Addr{}, errors.New("trusttunnel: no address for " + to.Host)
	}
	a := list[0].Unmap()
	for _, x := range list { // the server may have no IPv6, and it does not say so
		if x = x.Unmap(); x.Is4() {
			a = x
			break
		}
	}
	if p.names == nil {
		p.names, p.hosts = map[string]netip.Addr{}, map[netip.Addr]string{}
	}
	p.names[to.Host], p.hosts[a] = a, to.Host
	return a, nil
}

// wide: IPv4 is in the last four of sixteen bytes.
func wide(b []byte, a netip.Addr) []byte {
	if a.Is4() {
		b = append(b, make([]byte, 12)...)
	}
	return append(b, a.AsSlice()...)
}

const header = 16 + 2 + 16 + 2 // from, to

func (p *packets) WriteTo(b []byte, to uni.Target) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	a, err := p.address(to)
	if err != nil {
		return 0, err
	}
	out := binary.BigEndian.AppendUint32(make([]byte, 0, 4+header+1+len(app)+len(b)), uint32(header+1+len(app)+len(b)))
	out = wide(append(out, make([]byte, 18)...), a)
	out = binary.BigEndian.AppendUint16(out, to.Port)
	out = append(append(append(out, byte(len(app))), app...), b...)
	if _, err := p.c.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *packets) ReadFrom(b []byte) (int, uni.Target, error) {
	var h [4 + header]byte
	if _, err := io.ReadFull(p.c, h[:]); err != nil {
		return 0, uni.Target{}, err
	}
	size := int(binary.BigEndian.Uint32(h[:])) - header
	if size < 0 || size > 0xffff {
		return 0, uni.Target{}, errors.New("trusttunnel: bad packet")
	}
	x := make([]byte, size)
	if _, err := io.ReadFull(p.c, x); err != nil {
		return 0, uni.Target{}, err
	}
	a := netip.AddrFrom16([16]byte(h[4:]))
	if [12]byte(h[4:]) == [12]byte{} && a != netip.IPv6Loopback() {
		a = netip.AddrFrom4([4]byte(h[16:]))
	}
	from := uni.Target{IP: a, Port: binary.BigEndian.Uint16(h[20:])}
	p.mu.Lock()
	if name := p.hosts[a]; name != "" {
		from = uni.Target{Host: name, Port: from.Port}
	}
	p.mu.Unlock()
	return copy(b, x), from, nil
}

func (p *packets) SetReadDeadline(t time.Time) error { return p.c.SetReadDeadline(t) }
func (p *packets) Close() error                      { return p.c.Close() }
