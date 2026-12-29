// Package openvpn is an OpenVPN client: over UDP and TCP, with tls-auth, tls-crypt and tls-crypt-v2, with certificates and with
// a name and a password, with the ciphers that the server chooses and new keys while it works. Written after the description
// of the protocol in the sources of OpenVPN (doxygen, src/openvpn/ssl.h) and openvpn-rfc; no code is taken from there.
//
// Compression is refused: together with encryption it gives secrets away (VORACLE).
package openvpn

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/ipnet"
)

type Config struct {
	Server uni.Target
	TCP    bool
	CA     string // PEM; empty: those of the system
	Cert   string // PEM; empty: only the name and the password
	Key    string
	// TLSAuth, TLSCrypt and TLSCryptV2: at most one of them.
	TLSAuth, TLSCrypt, TLSCryptV2 string
	Direction                     string // of tls-auth: "", "0", "1"
	Username, Password            string
	Ciphers                       []string // data-ciphers; empty: the usual ones
	Cipher                        string   // for servers that do not agree on one
	Auth                          string   // the digest of CBC and of tls-auth; empty: SHA1
	// Name is what the certificate of the server has to say (verify-x509-name); empty: any name of this CA.
	Name     string
	Insecure bool // any certificate of the CA, also one that is not for servers
	// Framing is what the profile says of compression: "comp-lzo no", "compress stub-v2". Nothing is compressed in any case.
	Framing string
	MTU     int
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

var usualCiphers = []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"}

type client struct {
	c    Config
	via  uni.Dialer
	wrap func() wrapper
	// sent with the first packet, only with tls-crypt-v2
	hello []byte
	tls   *tls.Config
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	x := &client{c: c, via: via}
	if err := x.prepare(); err != nil {
		return nil, fmt.Errorf("openvpn: %w", err)
	}
	return ipnet.New(ipnet.Config{Name: "openvpn", Connect: x.connect, Resolve: c.Resolve}), nil
}

func (x *client) prepare() error {
	c := &x.c
	if len(c.Ciphers) == 0 {
		c.Ciphers = usualCiphers
	}
	c.Ciphers = slices.Clone(c.Ciphers)
	for i, name := range c.Ciphers {
		c.Ciphers[i] = strings.ToUpper(strings.TrimPrefix(name, "?"))
	}
	c.Ciphers = slices.DeleteFunc(c.Ciphers, func(name string) bool { _, ok := known[name]; return !ok })
	if c.Cipher = strings.ToUpper(c.Cipher); c.Cipher != "" {
		if _, ok := known[c.Cipher]; !ok {
			return fmt.Errorf("the cipher %q is not known: it is out of date, or misspelled", c.Cipher)
		}
		if !slices.Contains(c.Ciphers, c.Cipher) {
			c.Ciphers = append(c.Ciphers, c.Cipher)
		}
	}
	if len(c.Ciphers) == 0 {
		return errors.New("none of the ciphers is known")
	}
	hash, err := digest(c.Auth)
	if err != nil {
		return err
	}
	if err := new(reply).compression(strings.Fields(c.Framing)); err != nil {
		return err
	}
	switch {
	case c.TLSCryptV2 != "":
		k, wrapped, err := cryptV2(c.TLSCryptV2)
		if err != nil {
			return err
		}
		x.hello, x.wrap = wrapped, func() wrapper { return newCryptWrap(k) }
	case c.TLSCrypt != "":
		k, err := staticKey(c.TLSCrypt)
		if err != nil {
			return fmt.Errorf("tls-crypt: %w", err)
		}
		x.wrap = func() wrapper { return newCryptWrap(k) }
	case c.TLSAuth != "":
		k, err := staticKey(c.TLSAuth)
		if err != nil {
			return fmt.Errorf("tls-auth: %w", err)
		}
		out, in := 0, 0
		switch c.Direction {
		case "":
		case "0":
			in = 1
		case "1":
			out = 1
		default:
			return fmt.Errorf("key-direction is 0 or 1, not %q", c.Direction)
		}
		size := hash().Size()
		x.wrap = func() wrapper { return &authWrap{hash: hash, out: k.hmac(out)[:size], in: k.hmac(in)[:size]} }
	default:
		x.wrap = func() wrapper { return plainWrap{} }
	}
	var roots *x509.CertPool
	if c.CA != "" {
		if roots = x509.NewCertPool(); !roots.AppendCertsFromPEM([]byte(c.CA)) {
			return errors.New("the certificate of the CA cannot be read")
		}
	}
	usages := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} // otherwise any client of the same CA could pretend to be the server
	if c.Insecure {
		usages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	x.tls = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, // the name is not that of the site: it is checked below
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 {
				return errors.New("the server has no certificate")
			}
			leaf, middle := s.PeerCertificates[0], x509.NewCertPool()
			for _, m := range s.PeerCertificates[1:] {
				middle.AddCert(m)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: middle, KeyUsages: usages}); err != nil {
				return &ipnet.Refused{Err: fmt.Errorf("the certificate of the server: %w", err)}
			}
			if c.Name != "" && c.Name != leaf.Subject.CommonName && c.Name != leaf.Subject.String() && leaf.VerifyHostname(c.Name) != nil {
				return &ipnet.Refused{Err: fmt.Errorf("the certificate is of %q, not of %q", leaf.Subject.CommonName, c.Name)}
			}
			return nil
		}}
	if c.Cert != "" || c.Key != "" {
		pair, err := tls.X509KeyPair([]byte(c.Cert), []byte(c.Key))
		if err != nil {
			return fmt.Errorf("the certificate and the key of the client: %w", err)
		}
		x.tls.Certificates = []tls.Certificate{pair}
	} else if c.Username == "" {
		return errors.New("there is neither a certificate nor a name and a password")
	}
	return nil
}

// ---------- what carries the packets ----------

type carrier interface {
	send(p []byte) error
	receive(b []byte) (n int, err error)
	Close() error
}

type overUDP struct {
	uni.PacketConn
	to uni.Target
}

func (u *overUDP) send(p []byte) error { _, err := u.WriteTo(p, u.to); return err }
func (u *overUDP) receive(b []byte) (int, error) {
	n, _, err := u.ReadFrom(b)
	return n, err
}

type overTCP struct {
	net.Conn
	mu sync.Mutex
}

func (t *overTCP) send(p []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, err := t.Write(append(binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(p)), uint16(len(p))), p...))
	return err
}

func (t *overTCP) receive(b []byte) (int, error) {
	var size [2]byte
	if _, err := io.ReadFull(t.Conn, size[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n > len(b) {
		return 0, errors.New("a packet is too long")
	}
	return io.ReadFull(t.Conn, b[:n])
}

// ---------- a session ----------

type session struct {
	x             *client
	carrier       carrier
	wrap          wrapper
	local, remote [8]byte
	deliver       func([]byte)

	mu       sync.Mutex
	channels map[byte]*channel
	keys     [8]*dataKeys
	last     byte // the newest key

	sending atomic.Pointer[dataKeys]
	push    reply
	head    [4]byte // of the packets of version 2, without the key

	heard, said atomic.Int64 // Unix nanoseconds
	done        chan struct{}
	once        sync.Once
	err         error
}

func (x *client) connect(ctx context.Context, deliver func([]byte)) (ipnet.Tunnel, error) {
	s := &session{x: x, wrap: x.wrap(), deliver: deliver, channels: map[byte]*channel{}, done: make(chan struct{})}
	_, _ = rand.Read(s.local[:])
	if x.c.TCP {
		c, err := x.via.DialTCP(ctx, x.c.Server)
		if err != nil {
			return nil, err
		}
		s.carrier = &overTCP{Conn: c}
	} else {
		pc, err := x.via.ListenUDP(ctx, x.c.Server)
		if err != nil {
			return nil, err
		}
		s.carrier = &overUDP{pc, x.c.Server}
	}
	stop := context.AfterFunc(ctx, func() { s.end(context.Cause(ctx)) })
	defer stop()
	go s.receive()
	go s.tick()
	first := newChannel(s, 0)
	s.channels[0] = first
	op := byte(opResetClient2)
	if x.hello != nil {
		op = opResetClient3
	}
	err := first.send(op, nil)
	if err == nil {
		err = first.greeted()
	}
	if err == nil {
		err = s.agree(ctx, first, true)
	}
	if err != nil {
		if s.why() != nil && ctx.Err() == nil && !errors.As(err, new(*ipnet.Refused)) {
			err = s.why()
		}
		s.end(err)
		return nil, err
	}
	if !stop() { // the time is over just now
		return nil, context.Cause(ctx)
	}
	return s, nil
}

func (s *session) sendControl(op, id byte, body []byte) {
	head := append([]byte{op<<3 | id}, s.local[:]...)
	p := s.wrap.seal(head, body)
	if op == opResetClient3 {
		p = append(p, s.x.hello...)
	}
	_ = s.carrier.send(p)
}

func (s *session) receive() {
	b := make([]byte, 64<<10)
	for {
		n, err := s.carrier.receive(b)
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			if s.x.c.TCP || errors.Is(err, net.ErrClosed) {
				s.end(fmt.Errorf("the connection to the server is lost: %w", err))
				return
			}
			time.Sleep(10 * time.Millisecond) // about a packet that has not arrived
			continue
		}
		if n > 0 {
			s.packet(b[:n])
		}
	}
}

func (s *session) packet(p []byte) {
	op, id := p[0]>>3, p[0]&7
	if op == opData1 || op == opData2 {
		head := 1
		if op == opData2 {
			head = 4
		}
		s.mu.Lock()
		k := s.keys[id]
		s.mu.Unlock()
		if k == nil || len(p) <= head {
			return
		}
		if body, ok := k.open(head, p); ok {
			s.heard.Store(time.Now().UnixNano())
			if body = s.push.unframe(body); len(body) > 0 && !bytes.Equal(body, ping) {
				s.deliver(body)
			}
		}
		return
	}
	body, ok := s.wrap.open(p)
	if !ok || len(p) < headSize {
		return
	}
	from := [8]byte(p[1:headSize])
	s.mu.Lock()
	c := s.channels[id]
	switch {
	case s.remote == [8]byte{}:
		if op != opResetServer2 {
			s.mu.Unlock()
			return
		}
		s.remote = from
	case s.remote != from:
		s.mu.Unlock()
		return
	case op == opSoftReset && c == nil && id != 0:
		// the server wants new keys: everything as at the beginning, but for the settings
		c = newChannel(s, id)
		s.channels[id] = c
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), giveUp)
			defer cancel()
			err := c.send(opSoftReset, nil)
			if err == nil {
				err = s.agree(ctx, c, false)
			}
			if err != nil {
				s.end(fmt.Errorf("new keys: %w", err))
			}
		}()
	}
	s.mu.Unlock()
	if c != nil {
		s.heard.Store(time.Now().UnixNano())
		c.take(op, body)
	}
}

func (s *session) why() error {
	select {
	case <-s.done:
		return s.err
	default:
		return nil
	}
}

func (s *session) end(err error) {
	s.once.Do(func() {
		s.err = err
		close(s.done)
		s.mu.Lock()
		list := make([]*channel, 0, len(s.channels))
		for _, c := range s.channels {
			list = append(list, c)
		}
		s.mu.Unlock()
		for _, c := range list {
			c.end(err)
		}
		_ = s.carrier.Close()
	})
}

func (s *session) Settings() ipnet.Settings {
	return ipnet.Settings{Addresses: s.push.addresses, MTU: s.push.mtu}
}
func (s *session) Done() <-chan struct{} { return s.done }
func (s *session) Err() error            { return s.why() }
func (s *session) Close() error          { s.end(net.ErrClosed); return nil }

func (s *session) Send(p []byte) error {
	k := s.sending.Load()
	if k == nil {
		return errors.New("there is no key yet")
	}
	head := []byte{opData1<<3 | k.id}
	if s.push.peer >= 0 {
		head = []byte{opData2<<3 | k.id, s.head[1], s.head[2], s.head[3]}
	}
	out, err := k.seal(head, s.push.frame(p))
	if err != nil {
		s.end(err)
		return err
	}
	s.said.Store(time.Now().UnixNano())
	return s.carrier.send(out)
}

// ping is a packet of OpenVPN that is no IP packet: it only says that somebody is here.
var ping = []byte{0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48}

func (s *session) tick() {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-t.C:
			s.mu.Lock()
			for id, c := range s.channels {
				if k := s.keys[id]; k != nil && !k.expires.IsZero() && now.After(k.expires) {
					s.keys[id] = nil
					delete(s.channels, id)
					c.end(net.ErrClosed)
				}
			}
			s.mu.Unlock()
			s.repeat(now)
			s.alive(now)
		}
	}
}

// repeat looks at the channels without holding the session.
func (s *session) repeat(now time.Time) {
	s.mu.Lock()
	list := make([]*channel, 0, len(s.channels))
	for _, c := range s.channels {
		list = append(list, c)
	}
	s.mu.Unlock()
	for _, c := range list {
		c.tick(now)
	}
}

// alive says that we are here, and notices that the server is not any more.
func (s *session) alive(now time.Time) {
	if s.sending.Load() == nil {
		return
	}
	if d := s.push.ping; d > 0 && now.Sub(time.Unix(0, s.said.Load())) >= d {
		_ = s.Send(ping)
	}
	if d := s.push.restart; d > 0 && now.Sub(time.Unix(0, s.heard.Load())) >= d {
		s.end(errSilent)
	}
}

// ---------- TLS, the keys and the settings ----------

func (s *session) agree(ctx context.Context, ch *channel, first bool) error {
	if t, ok := ctx.Deadline(); ok {
		_ = ch.SetDeadline(t)
	}
	c := tls.Client(ch, s.x.tls)
	if err := c.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("TLS: %w", err)
	}
	var secret [48 + 32 + 32]byte
	_, _ = rand.Read(secret[:])
	if _, err := c.Write(s.x.hand(secret[:])); err != nil {
		return err
	}
	b := make([]byte, 64<<10)
	n, err := c.Read(b)
	if err != nil {
		return err
	}
	if n < 4+1+64 || b[4]&15 != 2 {
		if text := string(bytes.Trim(b[:n], "\x00")); strings.HasPrefix(text, "AUTH_FAILED") {
			return refusal(text)
		}
		return errors.New("the server has answered with something else instead of its part of the keys")
	}
	theirs := [64]byte(b[5:69])
	if first {
		if err := s.settings(ctx, c); err != nil {
			return err
		}
	}
	var k key2
	if s.push.exporter {
		state := c.ConnectionState()
		raw, err := state.ExportKeyingMaterial("EXPORTER-OpenVPN-datakeys", nil, len(k))
		if err != nil {
			return err
		}
		copy(k[:], raw)
	} else {
		master := prf(secret[:48], "OpenVPN master secret", secret[48:80], theirs[:32])(48)
		copy(k[:], prf(master, "OpenVPN key expansion", secret[80:], theirs[32:], s.local[:], s.remote[:])(len(k)))
	}
	hash, _ := digest(s.x.c.Auth)
	keys, err := newDataKeys(ch.id, s.push.cipher, hash, &k)
	if err != nil {
		return err
	}
	now := time.Now()
	s.mu.Lock()
	if old := s.keys[s.last]; old != nil && s.last != ch.id {
		old.expires = now.Add(time.Minute)
	}
	s.keys[ch.id], s.last = keys, ch.id
	s.mu.Unlock()
	if first {
		s.heard.Store(now.UnixNano())
		s.said.Store(now.UnixNano())
		s.sending.Store(keys)
	} else { // the server may need a moment to find our part good
		time.AfterFunc(2*time.Second, func() { s.sending.Store(keys) })
	}
	_ = ch.SetDeadline(time.Time{})
	go s.listen(c)
	return nil
}

// hand is our part of the keys, who we are and what we can do.
func (x *client) hand(secret []byte) []byte {
	b := append([]byte{0, 0, 0, 0, 2}, secret...)
	text := func(s string) {
		if s == "" {
			b = append(b, 0, 0)
			return
		}
		b = append(append(binary.BigEndian.AppendUint16(b, uint16(len(s)+1)), s...), 0)
	}
	c := &x.c
	cipherName, auth, bits := c.Cipher, strings.ToUpper(c.Auth), 0
	if cipherName == "" {
		cipherName = c.Ciphers[0]
	}
	if auth == "" {
		auth = "SHA1"
	}
	if known[cipherName].aead {
		auth = "[null-digest]"
	}
	bits = known[cipherName].key * 8
	proto := "UDPv4"
	if c.TCP {
		proto = "TCPv4_CLIENT"
	}
	text(fmt.Sprintf("V4,dev-type tun,link-mtu 1549,tun-mtu 1500,proto %s,cipher %s,auth %s,keysize %d,key-method 2,tls-client", proto, cipherName, auth, bits))
	text(c.Username)
	text(c.Password)
	// DATA_V2, REQUEST_PUSH, TLS_KEY_EXPORT
	platform := runtime.GOOS
	if platform == "windows" {
		platform = "win"
	}
	text("IV_VER=2.6.0\nIV_PLAT=" + platform + "\nIV_TCPNL=1\nIV_NCP=2\nIV_CIPHERS=" + strings.Join(c.Ciphers, ":") + "\nIV_PROTO=14\nIV_COMP_STUB=1\nIV_COMP_STUBv2=1\n")
	return b
}

func refusal(text string) error {
	_, why, _ := strings.Cut(strings.TrimRight(text, "\x00"), ",")
	if strings.HasPrefix(why, "TEMP") {
		return errors.New("the server asks to come later: " + why)
	}
	if why != "" {
		why = ": " + why
	}
	return &ipnet.Refused{Err: errors.New("the server does not take the name and the password" + why)}
}

// settings asks for the address and the rest until the server gives them.
func (s *session) settings(ctx context.Context, c net.Conn) error {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			if _, err := c.Write([]byte("PUSH_REQUEST\x00")); err != nil {
				return
			}
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
		}
	}()
	b := make([]byte, 64<<10)
	var options []string
	for {
		n, err := c.Read(b)
		if err != nil {
			return err
		}
		for _, text := range strings.Split(string(b[:n]), "\x00") {
			switch {
			case strings.HasPrefix(text, "AUTH_FAILED"):
				return refusal(text)
			case strings.HasPrefix(text, "AUTH_PENDING"), strings.HasPrefix(text, "INFO_PRE"), strings.HasPrefix(text, "CR_TEXT"):
				return &ipnet.Refused{Err: errors.New("the server wants a second step of the login: that needs the page or the code of its owner")}
			case strings.HasPrefix(text, "PUSH_REPLY"):
				more := false
				for _, o := range strings.Split(text, ",")[1:] {
					if o = strings.TrimSpace(o); o == "push-continuation 2" {
						more = true
					} else if o != "" && o != "push-continuation 1" {
						options = append(options, o)
					}
				}
				if !more {
					return s.use(options)
				}
			}
		}
	}
}

// listen hears what the server says later.
func (s *session) listen(c net.Conn) {
	b := make([]byte, 16<<10)
	for {
		n, err := c.Read(b)
		if err != nil {
			return // the channel is replaced by a newer one, or everything has ended
		}
		for _, text := range strings.Split(string(b[:n]), "\x00") {
			switch {
			case strings.HasPrefix(text, "AUTH_FAILED"):
				s.end(refusal(text))
			case strings.HasPrefix(text, "RESTART"), strings.HasPrefix(text, "HALT"), strings.HasPrefix(text, "EXIT"):
				s.end(errors.New("the server has ended the session: " + text))
			}
		}
	}
}

// reply are the settings of the server.
type reply struct {
	addresses     []netip.Prefix
	mtu           int
	peer          int // -1: the packets have no number of the peer
	cipher        string
	exporter      bool
	ping, restart time.Duration
	framing       byte // 0: none; else the first byte of a packet, or the way of stub-v2
}

const (
	noCompress     = 0xfa // "comp-lzo no": in front of every packet
	noCompressSwap = 0xfb // "compress": in front too, and the byte that was there is at the end
	stub2          = 0x50 // "compress stub-v2": only in front of packets that begin with it
)

func (s *session) use(options []string) error {
	r := reply{peer: -1, cipher: s.x.c.Cipher, mtu: 1400}
	_ = r.compression(strings.Fields(s.x.c.Framing))
	if r.cipher == "" {
		r.cipher = "AES-256-GCM" // what everybody means who says nothing
	}
	for _, o := range options {
		f := strings.Fields(o)
		number := func(i int) int {
			if i < len(f) {
				n, _ := strconv.Atoi(f[i])
				return n
			}
			return 0
		}
		switch f[0] {
		case "ifconfig": // what follows the address, the topology and the routes change nothing: everything goes to the server
			if len(f) < 2 {
				continue
			}
			if a, err := netip.ParseAddr(f[1]); err == nil {
				r.addresses = append(r.addresses, netip.PrefixFrom(a, a.BitLen()))
			}
		case "ifconfig-ipv6":
			if len(f) < 2 {
				continue
			}
			if p, err := netip.ParsePrefix(f[1]); err == nil {
				r.addresses = append(r.addresses, netip.PrefixFrom(p.Addr(), p.Addr().BitLen()))
			}
		case "peer-id":
			if n := number(1); n >= 0 && n < 1<<24 {
				r.peer = n
			}
		case "cipher":
			if len(f) > 1 {
				r.cipher = strings.ToUpper(f[1])
			}
		case "key-derivation":
			r.exporter = len(f) > 1 && f[1] == "tls-ekm"
		case "protocol-flags":
			r.exporter = r.exporter || slices.Contains(f, "tls-ekm")
		case "ping":
			r.ping = time.Duration(number(1)) * time.Second
		case "ping-restart":
			r.restart = time.Duration(number(1)) * time.Second
		case "tun-mtu":
			if n := number(1); n >= 576 && n < 1500 {
				r.mtu = min(r.mtu, n)
			}
		case "comp-lzo", "compress":
			if err := r.compression(f); err != nil {
				return &ipnet.Refused{Err: err}
			}
		}
	}
	if s.x.c.MTU > 0 {
		r.mtu = min(r.mtu, s.x.c.MTU)
	}
	if !slices.Contains(s.x.c.Ciphers, r.cipher) {
		return &ipnet.Refused{Err: fmt.Errorf("the server wants the cipher %s, it is not among those allowed: %s", r.cipher, strings.Join(s.x.c.Ciphers, ", "))}
	}
	if r.peer >= 0 {
		s.head = [4]byte{0, byte(r.peer >> 16), byte(r.peer >> 8), byte(r.peer)}
	}
	s.push = r
	return nil
}

// compression reads "comp-lzo no" or "compress stub-v2": the server thinks of compression, and only the byte that says "not
// compressed" is left of it.
func (r *reply) compression(f []string) error {
	what := ""
	if len(f) > 1 {
		what = f[1]
	}
	switch {
	case len(f) == 0:
	case f[0] == "comp-lzo" && (what == "" || what == "no" || what == "adaptive" || what == "yes"):
		r.framing = noCompress // what the server compresses is thrown away, and it is told that we cannot
	case f[0] == "compress" && (what == "" || what == "stub"):
		r.framing = noCompressSwap
	case f[0] == "compress" && what == "stub-v2":
		r.framing = stub2
	case f[0] == "compress" && what == "migrate":
	default:
		return fmt.Errorf("the compression %q is refused: together with encryption it gives secrets away", strings.Join(f, " "))
	}
	return nil
}

func (r *reply) frame(p []byte) []byte {
	switch r.framing {
	case noCompress:
		return append([]byte{noCompress}, p...)
	case noCompressSwap:
		if len(p) == 0 {
			return p
		}
		out := append([]byte{noCompressSwap}, p[1:]...)
		return append(out, p[0])
	case stub2:
		if len(p) > 0 && p[0] == stub2 {
			return append([]byte{stub2, 0}, p...)
		}
	}
	return p
}

func (r *reply) unframe(p []byte) []byte {
	if r.framing == 0 || len(p) == 0 {
		return p
	}
	switch {
	case r.framing == stub2:
		if p[0] == stub2 && len(p) > 1 && p[1] == 0 {
			return p[2:]
		}
		return p
	case p[0] == noCompress:
		return p[1:]
	case p[0] == noCompressSwap && len(p) > 1:
		out := bytes.Clone(p[1:])
		first := out[len(out)-1]
		return append([]byte{first}, out[:len(out)-1]...)
	}
	return nil // compressed after all
}
