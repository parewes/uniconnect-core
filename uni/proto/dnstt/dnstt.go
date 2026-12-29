// Package dnstt is a tunnel through DNS queries (dnstt by David Fifield, https://www.bamsoftware.com/software/dnstt/). It is slow,
// tens of kilobytes per second over public resolvers, but works where only DNS is let through. Nothing uses it unless a config
// asks for it.
//
// The dnstt server forwards every stream to one fixed place, usually a SOCKS5, Shadowsocks or SSH server on the same machine. So
// this is only a way to a server: another server goes "via" it, and its address is not looked at.
package dnstt

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/noise"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"

	"github.com/parewes/uniconnect-core/v2/uni"
)

type Config struct {
	// Domain is delegated to the server (NS record): "t.example.com".
	Domain string
	// PublicKey of the server, 64 hex digits.
	PublicKey string
	// Resolver: "https://host/dns-query", "tls://host:853", "udp://host:53" or "host:53".
	Resolver string
	// ServerName is instead of the name of the resolver in TLS.
	ServerName string
	Insecure   bool
	// Senders is how many requests to an https resolver go at once; 0: 8.
	Senders int
	// Resolve finds the address of a plain resolver that is given by name.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

type client struct {
	c        Config
	via      uni.Dialer
	domain   dns.Name
	key      []byte
	kind, at string // doh: a URL; dot, udp: host:port
	mtu      int

	mu      sync.Mutex
	session *session
	closed  bool
}

type session struct {
	transport net.PacketConn
	packets   *DNSPacketConn
	kcp       *kcp.UDPSession
	mux       *smux.Session
}

func (s *session) close() {
	if s.mux != nil {
		_ = s.mux.Close()
	}
	if s.kcp != nil {
		_ = s.kcp.Close()
	}
	if s.packets != nil {
		_ = s.packets.Close()
	}
	if s.transport != nil {
		_ = s.transport.Close()
	}
}

// New checks the config; nothing is dialed.
func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	domain, err := dns.ParseName(c.Domain)
	if err != nil || c.Domain == "" {
		return nil, fmt.Errorf("dnstt: bad domain %q", c.Domain)
	}
	key, err := noise.DecodeKey(c.PublicKey)
	if err != nil {
		return nil, errors.New("dnstt: bad public key")
	}
	d := &client{c: c, via: via, domain: domain, key: key}
	if d.kind, d.at, err = resolver(c.Resolver); err != nil {
		return nil, err
	}
	if d.mtu = capacity(domain) - 8 - 1 - numPadding - 1; d.mtu < 80 {
		return nil, fmt.Errorf("dnstt: the domain %s leaves only %d bytes for data", domain, d.mtu)
	}
	return d, nil
}

func resolver(s string) (kind, at string, err error) {
	port := func(s, usual string) string {
		if _, _, err := net.SplitHostPort(s); err == nil {
			return s
		}
		return net.JoinHostPort(strings.Trim(s, "[]"), usual)
	}
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return "", "", errors.New("dnstt: a resolver is needed: https://…/dns-query, tls://host:853 or udp://host:53")
	case strings.HasPrefix(s, "https://"):
		if u, err := url.Parse(s); err != nil || u.Host == "" {
			return "", "", errors.New("dnstt: bad resolver")
		}
		return "doh", s, nil
	case strings.HasPrefix(s, "tls://"):
		return "dot", port(strings.TrimPrefix(s, "tls://"), "853"), nil
	case strings.HasPrefix(s, "udp://"):
		return "udp", port(strings.TrimPrefix(s, "udp://"), "53"), nil
	case strings.Contains(s, "://"):
		return "", "", fmt.Errorf("dnstt: unknown kind of resolver %q", s)
	}
	return "udp", port(s, "53"), nil
}

// capacity is how many bytes of data fit into the name of a query, after dnstt-client.
func capacity(domain dns.Name) int {
	n := 255 - 1
	for _, label := range domain {
		n -= len(label) + 1
	}
	return n * 63 / 64 * 5 / 8
}

func (d *client) tls(host string) *tls.Config {
	if d.c.ServerName != "" {
		host = d.c.ServerName
	}
	return &tls.Config{ServerName: host, InsecureSkipVerify: d.c.Insecure}
}

func (d *client) dial(ctx context.Context, address string) (net.Conn, error) {
	to, err := uni.ParseTarget(address)
	if err != nil {
		return nil, err
	}
	return d.via.DialTCP(ctx, to)
}

func (d *client) transport(ctx context.Context) (net.PacketConn, net.Addr, error) {
	switch d.kind {
	case "doh":
		u, _ := url.Parse(d.at)
		cfg := d.tls(u.Hostname())
		cfg.NextProtos = []string{"h2", "http/1.1"}
		t := &http.Transport{ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 4, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 15 * time.Second,
			TLSClientConfig: cfg, DialContext: func(ctx context.Context, _, address string) (net.Conn, error) { return d.dial(ctx, address) }}
		senders := d.c.Senders
		if senders <= 0 {
			senders = 8
		}
		pc, err := NewHTTPPacketConn(t, d.at, senders)
		return pc, turbotunnel.DummyAddr{}, err
	case "dot":
		pc, err := NewTLSPacketConn(d.at, func(ctx context.Context, _, address string) (net.Conn, error) {
			raw, err := d.dial(ctx, address)
			if err != nil {
				return nil, err
			}
			host, _, _ := net.SplitHostPort(address)
			c := tls.Client(raw, d.tls(host))
			if err := c.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return c, nil
		})
		return pc, turbotunnel.DummyAddr{}, err
	}
	to, err := uni.ParseTarget(d.at)
	if err != nil {
		return nil, nil, err
	}
	if to.IsDomain() {
		if d.c.Resolve == nil {
			return nil, nil, fmt.Errorf("the resolver %s has to be an address", to.Host)
		}
		list, err := d.c.Resolve(ctx, to.Host)
		if err != nil {
			return nil, nil, err
		}
		if len(list) == 0 {
			return nil, nil, errors.New("no address for " + to.Host)
		}
		to = uni.Target{IP: list[0], Port: to.Port}
	}
	pc, err := d.via.ListenUDP(ctx, to)
	if err != nil {
		return nil, nil, err
	}
	return &packets{pc, to}, net.UDPAddrFromAddrPort(netip.AddrPortFrom(to.IP, to.Port)), nil
}

// packets is a packet socket of the engine as the library wants it. There is one peer: the resolver.
type packets struct {
	uni.PacketConn
	to uni.Target
}

func (p *packets) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := p.PacketConn.ReadFrom(b)
	return n, net.UDPAddrFromAddrPort(netip.AddrPortFrom(from.IP, from.Port)), err
}
func (p *packets) WriteTo(b []byte, _ net.Addr) (int, error) { return p.PacketConn.WriteTo(b, p.to) }
func (p *packets) LocalAddr() net.Addr                       { return &net.UDPAddr{} }
func (p *packets) SetDeadline(t time.Time) error             { return p.SetReadDeadline(t) }
func (p *packets) SetWriteDeadline(time.Time) error          { return nil }

// current is the session in use; the first one, or one after a session that has ended, is made here.
func (d *client) current(ctx context.Context) (*smux.Session, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.closed:
		return nil, net.ErrClosed
	case d.session != nil && !d.session.mux.IsClosed():
		return d.session.mux, nil
	case d.session != nil:
		d.session.close()
		d.session = nil
	}
	s, err := d.begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("dnstt: %w", err)
	}
	d.session = s
	return s.mux, nil
}

func (d *client) begin(ctx context.Context) (s *session, err error) {
	s = &session{}
	defer func() {
		if err != nil {
			s.close()
		}
	}()
	transport, at, err := d.transport(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolver: %w", err)
	}
	s.transport = transport
	s.packets = NewDNSPacketConn(transport, at, d.domain)
	if s.kcp, err = kcp.NewConn2(at, nil, 0, 0, s.packets); err != nil {
		return nil, err
	}
	s.kcp.SetStreamMode(true)
	s.kcp.SetNoDelay(0, 0, 0, 1)
	s.kcp.SetWindowSize(turbotunnel.QueueSize/2, turbotunnel.QueueSize/2)
	if !s.kcp.SetMtu(d.mtu) {
		return nil, fmt.Errorf("the packets cannot be %d bytes long", d.mtu)
	}
	// the handshake is the first way there and back through DNS: it must not take forever
	end := time.Now().Add(45 * time.Second)
	if t, ok := ctx.Deadline(); ok && t.Before(end) {
		end = t
	}
	_ = s.kcp.SetDeadline(end)
	rw, err := noise.NewClient(s.kcp, d.key)
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	_ = s.kcp.SetDeadline(time.Time{})
	cfg := smux.DefaultConfig()
	cfg.Version, cfg.KeepAliveTimeout, cfg.MaxStreamBuffer = 2, 2*time.Minute, 1<<20
	s.mux, err = smux.Client(rw, cfg)
	return s, err
}

// DialTCP: the server decides where the connection goes, the target is not told to it.
func (d *client) DialTCP(ctx context.Context, _ uni.Target) (net.Conn, error) {
	var last error
	for range 2 { // a session may end between the look at it and the use of it
		m, err := d.current(ctx)
		if err != nil {
			return nil, err
		}
		c, err := m.OpenStream()
		if err == nil {
			return c, nil
		}
		last = err
		d.mu.Lock()
		if d.session != nil && d.session.mux == m {
			d.session.close()
			d.session = nil
		}
		d.mu.Unlock()
	}
	return nil, last
}

func (d *client) ListenUDP(context.Context, uni.Target) (uni.PacketConn, error) {
	return nil, uni.ErrNoUDP
}

// Reset drops the session, the next connection opens another one.
func (d *client) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.session != nil {
		d.session.close()
		d.session = nil
	}
}

func (d *client) Close() error {
	d.Reset()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	return nil
}

// logf gets the messages of the files taken from dnstt-client; nobody reads them.
func logf(string, ...any) {}
