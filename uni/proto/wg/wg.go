// Package wg is the WireGuard and AmneziaWG client. The protocol itself is amneziawg-go (MIT), which without the
// parameters of AmneziaWG is plain WireGuard; here is everything around it.
package wg

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	awg3 "github.com/metacubex/amneziawg-go/device"
	awg "github.com/metacubex/amneziawg-go/device_v1"
	"github.com/metacubex/wireguard-go/device"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// Peer is a server.
type Peer struct {
	Server       uni.Target
	PublicKey    string // base64
	PreSharedKey string
	AllowedIPs   []string // empty: everything
	Reserved     []byte   // 3 bytes, for WARP
	Keepalive    int      // seconds
}

type Config struct {
	PrivateKey string
	Addresses  []string // of this device in the tunnel, "10.0.0.2/32" or without the length
	MTU        int      // 1408 by default
	Peers      []Peer
	Amnezia    *Amnezia
	// Resolve finds the addresses of names people connect to through the tunnel; nil means the resolver of the system.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

// Amnezia are the parameters of AmneziaWG. H1–H4 may be ranges ("5-10") from version 2.0 on.
type Amnezia struct {
	Version                int // 3 chooses the implementation of version 3, anything else that of 1.x and 2.0
	JC, JMin, JMax         int
	S1, S2, S3, S4         int
	H1, H2, H3, H4         string
	I1, I2, I3, I4, I5     string
	J1, J2, J3             string // only 1.5
	ITime                  int64  // only 1.5
	HeaderProtectionKey    string // base64; this and the rest: version 3
	ContentPaddingAddition string
	RekeyAfterTime         string
	RekeyTimeout           string
	RejectAfterTime        string
	KeepaliveTimeout       string
	MaxHandshakeAttempts   string
	RandomTrailers         bool
	DisableCookies         bool
}

type engine interface {
	IpcSet(string) error
	Up() error
	Close()
}

type client struct {
	c     Config
	setup string
	addrs []netip.Prefix
	bind  *bind

	mu     sync.Mutex
	net    *netstack
	engine engine
	closed bool
}

func hexKey(what, s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("the %s must be 32 bytes in base64", what)
	}
	return hex.EncodeToString(b), nil
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	fail := func(err error) (uni.Outbound, error) { return nil, fmt.Errorf("wireguard: %w", err) }
	if len(c.Peers) == 0 {
		return fail(errors.New("no server"))
	}
	if c.MTU == 0 {
		c.MTU = 1408
	}
	w := &client{c: c}
	for _, s := range c.Addresses {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return fail(fmt.Errorf("bad address %q", s))
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		w.addrs = append(w.addrs, p)
	}
	if len(w.addrs) == 0 {
		return fail(errors.New("the tunnel has no address"))
	}
	var b strings.Builder
	line := func(k, v string) { b.WriteString(k + "=" + v + "\n") }
	key, err := hexKey("private key", c.PrivateKey)
	if err != nil {
		return fail(err)
	}
	line("private_key", key)
	if c.Amnezia != nil {
		if err := c.Amnezia.write(line); err != nil {
			return fail(err)
		}
	}
	w.bind = &bind{via: via, first: c.Peers[0].Server, single: len(c.Peers) == 1, reserved: map[uni.Target][3]byte{}, zero: c.Amnezia == nil}
	for _, p := range c.Peers {
		if key, err = hexKey("public key", p.PublicKey); err != nil {
			return fail(err)
		}
		line("public_key", key)
		line("endpoint", p.Server.String())
		if p.PreSharedKey != "" {
			if key, err = hexKey("pre-shared key", p.PreSharedKey); err != nil {
				return fail(err)
			}
			line("preshared_key", key)
		}
		if p.Keepalive > 0 {
			line("persistent_keepalive_interval", strconv.Itoa(p.Keepalive))
		}
		allowed := p.AllowedIPs
		if len(allowed) == 0 {
			allowed = []string{"0.0.0.0/0", "::/0"}
		}
		for _, a := range allowed {
			if _, err := netip.ParsePrefix(a); err != nil {
				return fail(fmt.Errorf("bad allowed address %q", a))
			}
			line("allowed_ip", a)
		}
		switch len(p.Reserved) {
		case 0:
		case 3:
			w.bind.reserved[p.Server] = [3]byte(p.Reserved)
		default:
			return fail(errors.New("reserved must be 3 bytes"))
		}
	}
	w.setup = b.String()
	return w, nil
}

func (a *Amnezia) write(line func(k, v string)) error {
	number := func(k string, v int) {
		if v != 0 {
			line(k, strconv.Itoa(v))
		}
	}
	text := func(k, v string) {
		if v != "" {
			line(k, v)
		}
	}
	for _, v := range []string{a.H1, a.H2, a.H3, a.H4, a.I1, a.I2, a.I3, a.I4, a.I5, a.J1, a.J2, a.J3, a.ContentPaddingAddition, a.RekeyAfterTime,
		a.RekeyTimeout, a.RejectAfterTime, a.KeepaliveTimeout, a.MaxHandshakeAttempts} {
		if strings.ContainsAny(v, "\r\n") { // would add settings of its own
			return errors.New("a parameter of AmneziaWG has a line break")
		}
	}
	number("jc", a.JC)
	number("jmin", a.JMin)
	number("jmax", a.JMax)
	number("s1", a.S1)
	number("s2", a.S2)
	number("s3", a.S3)
	number("s4", a.S4)
	for i, v := range []string{a.H1, a.H2, a.H3, a.H4} {
		text("h"+strconv.Itoa(i+1), v)
	}
	for i, v := range []string{a.I1, a.I2, a.I3, a.I4, a.I5} {
		text("i"+strconv.Itoa(i+1), v)
	}
	if a.Version != 3 {
		if a.HeaderProtectionKey != "" || a.ContentPaddingAddition != "" || a.RandomTrailers || a.DisableCookies {
			return errors.New("these parameters of AmneziaWG need version 3")
		}
		for i, v := range []string{a.J1, a.J2, a.J3} {
			text("j"+strconv.Itoa(i+1), v)
		}
		number("itime", int(a.ITime))
		return nil
	}
	if a.J1 != "" || a.J2 != "" || a.J3 != "" || a.ITime != 0 {
		return errors.New("j1–j3 and itime are not in version 3 of AmneziaWG")
	}
	if a.HeaderProtectionKey != "" {
		key, err := hexKey("header protection key", a.HeaderProtectionKey)
		if err != nil {
			return err
		}
		if min(a.S1, a.S2, a.S3, a.S4) < awg3.HeaderCipherNonceSize { // the library says so only when the tunnel starts
			return fmt.Errorf("with a header protection key s1–s4 must be at least %d", awg3.HeaderCipherNonceSize)
		}
		line("header_protection_key", key)
	}
	text("content_padding_addition", a.ContentPaddingAddition)
	text("rekey_after_time", a.RekeyAfterTime)
	text("rekey_timeout", a.RekeyTimeout)
	text("reject_after_time", a.RejectAfterTime)
	text("keepalive_timeout", a.KeepaliveTimeout)
	text("max_handshake_attempts", a.MaxHandshakeAttempts)
	if a.RandomTrailers {
		line("random_trailers", "1")
	}
	if a.DisableCookies {
		line("disable_cookies", "1")
	}
	return nil
}

// start brings the tunnel up on the first use: a subscription may have a hundred servers, each with a stack of its own.
func (w *client) start() (*netstack, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil, net.ErrClosed
	}
	if w.net != nil {
		return w.net, nil
	}
	n, err := newStack(w.addrs, w.c.MTU)
	if err != nil {
		return nil, fmt.Errorf("wireguard: %w", err)
	}
	quiet := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	var e engine
	if w.c.Amnezia != nil && w.c.Amnezia.Version == 3 {
		e = awg3.NewDevice(n, w.bind, quiet, 0)
	} else {
		e = awg.NewDevice(n, w.bind, quiet, 0)
	}
	if err = e.IpcSet(w.setup); err == nil {
		err = e.Up()
	}
	if err != nil {
		e.Close() // closes the stack too
		return nil, fmt.Errorf("wireguard: %w", err)
	}
	w.net, w.engine = n, e
	return n, nil
}

// resolve: IP packets have no names in them.
func (w *client) resolve(ctx context.Context, to uni.Target) (netip.AddrPort, error) {
	if !to.IsDomain() {
		return netip.AddrPortFrom(to.IP, to.Port), nil
	}
	lookup := w.c.Resolve
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	addrs, err := lookup(ctx, to.Host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	has := func(v4 bool) bool {
		return slices.ContainsFunc(w.addrs, func(p netip.Prefix) bool { return p.Addr().Is4() == v4 })
	}
	for _, a := range addrs { // the first the tunnel has an address for
		if a = a.Unmap(); has(a.Is4()) {
			return netip.AddrPortFrom(a, to.Port), nil
		}
	}
	return netip.AddrPort{}, errors.New("wireguard: no usable address for " + to.Host)
}

func (w *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	n, err := w.start()
	if err != nil {
		return nil, err
	}
	addr, err := w.resolve(ctx, to)
	if err != nil {
		return nil, err
	}
	return n.dialTCP(ctx, addr)
}

func (w *client) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	n, err := w.start()
	if err != nil {
		return nil, err
	}
	addr, err := w.resolve(ctx, first)
	if err != nil {
		return nil, err
	}
	pc, err := n.listenUDP(addr)
	if err != nil {
		return nil, err
	}
	u := &packetConn{PacketConn: pc, w: w}
	if first.IsDomain() {
		u.remember(first, addr)
	}
	return u, nil
}

func (w *client) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	if w.engine != nil {
		w.engine.Close()
		w.engine = nil
	}
	return nil
}

// packetConn gives the answers of a peer that is known by its name back under this name: the program asked for it.
type packetConn struct {
	net.PacketConn
	w      *client
	mu     sync.Mutex
	byName map[uni.Target]netip.AddrPort
	byAddr map[netip.AddrPort]uni.Target
}

func (c *packetConn) remember(name uni.Target, addr netip.AddrPort) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byName == nil {
		c.byName, c.byAddr = map[uni.Target]netip.AddrPort{}, map[netip.AddrPort]uni.Target{}
	}
	c.byName[name], c.byAddr[addr] = addr, name
}

func (c *packetConn) WriteTo(p []byte, to uni.Target) (int, error) {
	addr := netip.AddrPortFrom(to.IP, to.Port)
	if to.IsDomain() {
		c.mu.Lock()
		known, ok := c.byName[to]
		c.mu.Unlock()
		if addr = known; !ok {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var err error
			if addr, err = c.w.resolve(ctx, to); err != nil {
				return 0, err
			}
			c.remember(to, addr)
		}
	}
	return c.PacketConn.WriteTo(p, net.UDPAddrFromAddrPort(addr))
}

func (c *packetConn) ReadFrom(p []byte) (int, uni.Target, error) {
	n, from, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		return n, uni.Target{}, err
	}
	u, ok := from.(*net.UDPAddr)
	if !ok {
		return n, uni.Target{}, errors.New("wireguard: unexpected address " + from.String())
	}
	addr := netip.AddrPortFrom(u.AddrPort().Addr().Unmap(), uint16(u.Port))
	c.mu.Lock()
	name, known := c.byAddr[addr]
	c.mu.Unlock()
	if known {
		return n, name, nil
	}
	return n, uni.Target{IP: addr.Addr(), Port: addr.Port()}, nil
}
