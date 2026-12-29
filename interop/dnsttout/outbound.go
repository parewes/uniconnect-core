// Package dnsttout is a sing-box outbound of type "dnstt": a tunnel through DNS queries
// (dnstt by David Fifield, https://www.bamsoftware.com/software/dnstt/). It is slow (tens of KB/s
// over public resolvers) but works where only DNS is let through: captive portals, "white lists".
//
// The dnstt server forwards every stream to one fixed upstream (usually a SOCKS5, Shadowsocks or SSH
// server on the same machine), so the outbound is a transport: put it as "detour" of the outbound that
// speaks to that upstream, e.g.
//
//	{"type":"dnstt","tag":"dns-tunnel","domain":"t.example.com","public_key":"<64 hex>",
//	 "resolver":"https://dns.google/dns-query"}
//	{"type":"socks","tag":"via-dns","server":"127.0.0.1","server_port":1080,"detour":"dns-tunnel"}
//
// The server address of the upper outbound is ignored, every connection goes to the dnstt upstream.
package dnsttout

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/noise"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

const Type = "dnstt"

type Options struct {
	// Domain delegated to the dnstt server (NS record), e.g. "t.example.com".
	Domain string `json:"domain"`
	// PublicKey of the server, 64 hex digits (dnstt-server -gen-key prints it).
	PublicKey string `json:"public_key"`
	// Resolver: "https://host/dns-query" (DoH), "tls://host:853" (DoT) or "udp://host:53" / "host:53" (plain DNS).
	Resolver string `json:"resolver"`
	// TLSServerName overrides SNI for DoH/DoT; TLSInsecure skips certificate checks (tests only).
	TLSServerName string `json:"tls_server_name,omitempty"`
	TLSInsecure   bool   `json:"tls_insecure,omitempty"`
	// Senders is the number of parallel DoH requests (default 8).
	Senders int `json:"senders,omitempty"`

	option.DialerOptions
}

func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, Type, New)
}

var _ adapter.Outbound = (*Outbound)(nil)

type Outbound struct {
	outbound.Adapter
	logger    log.ContextLogger
	dnsRouter adapter.DNSRouter
	dialer    N.Dialer
	options   Options
	domain    dns.Name
	pubkey    []byte
	kind      string // doh | dot | udp
	target    string // URL for DoH, host:port otherwise
	mtu       int

	access  sync.Mutex
	session *session
	closed  bool
}

type session struct {
	transport net.PacketConn
	pconn     *DNSPacketConn
	kcp       *kcp.UDPSession
	mux       *smux.Session
}

func (s *session) Close() {
	if s.mux != nil {
		_ = s.mux.Close()
	}
	if s.kcp != nil {
		_ = s.kcp.Close()
	}
	if s.pconn != nil {
		_ = s.pconn.Close()
	}
	if s.transport != nil {
		_ = s.transport.Close()
	}
}

func New(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	domain, err := dns.ParseName(options.Domain)
	if err != nil || options.Domain == "" {
		return nil, fmt.Errorf("dnstt: invalid domain %q", options.Domain)
	}
	pubkey, err := noise.DecodeKey(options.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("dnstt: public_key: %w", err)
	}
	kind, target, err := parseResolver(options.Resolver)
	if err != nil {
		return nil, err
	}
	mtu := dnsNameCapacity(domain) - 8 - 1 - numPadding - 1
	if mtu < 80 {
		return nil, fmt.Errorf("dnstt: domain %s leaves only %d bytes for payload", domain, mtu)
	}
	outDialer, err := dialer.New(ctx, options.DialerOptions, true)
	if err != nil {
		return nil, err
	}
	logOnce.Do(func() { logf = func(format string, v ...any) { logger.Debug("dnstt: ", fmt.Sprintf(format, v...)) } })
	return &Outbound{
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
		Adapter:   outbound.NewAdapterWithDialerOptions(Type, tag, []string{N.NetworkTCP}, options.DialerOptions),
		logger:    logger,
		dialer:    outDialer,
		options:   options,
		domain:    domain,
		pubkey:    pubkey,
		kind:      kind,
		target:    target,
		mtu:       mtu,
	}, nil
}

func parseResolver(s string) (kind, target string, err error) {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return "", "", errors.New("dnstt: resolver is required (https://…/dns-query, tls://host:853 or udp://host:53)")
	case strings.HasPrefix(s, "https://"):
		if _, err := url.Parse(s); err != nil {
			return "", "", fmt.Errorf("dnstt: resolver: %w", err)
		}
		return "doh", s, nil
	case strings.HasPrefix(s, "tls://"):
		target = withPort(strings.TrimPrefix(s, "tls://"), "853")
		return "dot", target, nil
	case strings.HasPrefix(s, "udp://"):
		return "udp", withPort(strings.TrimPrefix(s, "udp://"), "53"), nil
	case strings.Contains(s, "://"):
		return "", "", fmt.Errorf("dnstt: unsupported resolver %q", s)
	default:
		return "udp", withPort(s, "53"), nil
	}
}

func withPort(hostport, port string) string {
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return hostport
	}
	return net.JoinHostPort(strings.Trim(hostport, "[]"), port)
}

// dnsNameCapacity is copied from dnstt-client: how many bytes of payload fit in a query name.
func dnsNameCapacity(domain dns.Name) int {
	capacity := 255
	capacity -= 1
	for _, label := range domain {
		capacity -= len(label) + 1
	}
	capacity = capacity * 63 / 64
	capacity = capacity * 5 / 8
	return capacity
}

func (h *Outbound) tlsConfig(host string) *tls.Config {
	name := h.options.TLSServerName
	if name == "" {
		name = host
	}
	return &tls.Config{ServerName: name, InsecureSkipVerify: h.options.TLSInsecure, NextProtos: []string{"h2", "http/1.1"}}
}

// dialTLS goes through the sing-box dialer: sockets are bound to the real interface, never to our TUN.
func (h *Outbound) dialTLS(ctx context.Context, address string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(address)
	raw, err := h.dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(address))
	if err != nil {
		return nil, err
	}
	cfg := h.tlsConfig(host)
	if h.kind == "dot" {
		cfg.NextProtos = nil
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

func (h *Outbound) openTransport(ctx context.Context) (net.PacketConn, net.Addr, error) {
	switch h.kind {
	case "doh":
		u, _ := url.Parse(h.target)
		rt := &http.Transport{
			Proxy:               nil,
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 15 * time.Second,
			TLSClientConfig:     h.tlsConfig(u.Hostname()),
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return h.dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(address))
			},
		}
		senders := h.options.Senders
		if senders <= 0 {
			senders = 8
		}
		pc, err := NewHTTPPacketConn(rt, h.target, senders)
		return pc, turbotunnel.DummyAddr{}, err
	case "dot":
		pc, err := NewTLSPacketConn(h.target, func(ctx context.Context, network, addr string) (net.Conn, error) {
			return h.dialTLS(ctx, addr)
		})
		return pc, turbotunnel.DummyAddr{}, err
	default:
		dest := M.ParseSocksaddr(h.target)
		pc, err := h.dialer.ListenPacket(ctx, dest)
		if err != nil {
			return nil, nil, err
		}
		if dest.IsFqdn() {
			// plain DNS to a resolver given by name: resolve once with the sing-box DNS
			if h.dnsRouter == nil {
				_ = pc.Close()
				return nil, nil, fmt.Errorf("dnstt: resolver %s must be an IP address", dest.Fqdn)
			}
			addrs, err := h.dnsRouter.Lookup(ctx, dest.Fqdn, adapter.DNSQueryOptions{})
			if err != nil || len(addrs) == 0 {
				_ = pc.Close()
				return nil, nil, fmt.Errorf("dnstt: resolve %s: %v", dest.Fqdn, err)
			}
			dest = M.SocksaddrFrom(addrs[0], dest.Port)
		}
		return pc, dest.UDPAddr(), nil
	}
}

// current returns a live session, creating it on first use or after the previous one died.
func (h *Outbound) current(ctx context.Context) (*smux.Session, error) {
	h.access.Lock()
	defer h.access.Unlock()
	if h.closed {
		return nil, net.ErrClosed
	}
	if h.session != nil && !h.session.mux.IsClosed() {
		return h.session.mux, nil
	}
	if h.session != nil {
		h.session.Close()
		h.session = nil
	}
	s, err := h.newSession(ctx)
	if err != nil {
		return nil, err
	}
	h.session = s
	return s.mux, nil
}

func (h *Outbound) newSession(ctx context.Context) (*session, error) {
	s := &session{}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()
	transport, addr, err := h.openTransport(ctx)
	if err != nil {
		return nil, fmt.Errorf("dnstt: resolver %s: %w", h.options.Resolver, err)
	}
	s.transport = transport
	s.pconn = NewDNSPacketConn(transport, addr, h.domain)
	conn, err := kcp.NewConn2(addr, nil, 0, 0, s.pconn)
	if err != nil {
		return nil, fmt.Errorf("dnstt: kcp: %w", err)
	}
	s.kcp = conn
	conn.SetStreamMode(true)
	conn.SetNoDelay(0, 0, 0, 1)
	conn.SetWindowSize(turbotunnel.QueueSize/2, turbotunnel.QueueSize/2)
	if !conn.SetMtu(h.mtu) {
		return nil, fmt.Errorf("dnstt: cannot set MTU %d", h.mtu)
	}
	// the Noise handshake is the first round trip through DNS: bound it in time
	_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
	rw, err := noise.NewClient(conn, h.pubkey)
	if err != nil {
		return nil, fmt.Errorf("dnstt: handshake: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveTimeout = 2 * time.Minute
	cfg.MaxStreamBuffer = 1 << 20
	mux, err := smux.Client(rw, cfg)
	if err != nil {
		return nil, fmt.Errorf("dnstt: smux: %w", err)
	}
	s.mux = mux
	h.logger.Info("dnstt session ", fmt.Sprintf("%08x", conn.GetConv()), " via ", h.kind, " ", h.options.Resolver, ", MTU ", h.mtu)
	ok = true
	return s, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkTCP {
		return nil, N.ErrUnknownNetwork
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound connection through DNS tunnel (upstream of the dnstt server)")
	mux, err := h.current(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := mux.OpenStream()
	if err != nil {
		// session may have died between the check and the open: one retry with a new session
		h.access.Lock()
		if h.session != nil && h.session.mux == mux {
			h.session.Close()
			h.session = nil
		}
		h.access.Unlock()
		if mux, err = h.current(ctx); err != nil {
			return nil, err
		}
		if stream, err = mux.OpenStream(); err != nil {
			return nil, err
		}
	}
	return stream, nil
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("dnstt: UDP is not supported (use UDP over TCP of the upper protocol)")
}

func (h *Outbound) Close() error {
	h.access.Lock()
	defer h.access.Unlock()
	h.closed = true
	if h.session != nil {
		h.session.Close()
		h.session = nil
	}
	return nil
}

// logf receives the debug messages of the copied dnstt transports.
var (
	logf    = func(string, ...any) {}
	logOnce sync.Once
)
