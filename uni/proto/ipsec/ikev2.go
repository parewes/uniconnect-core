package ipsec

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/ipnet"
)

// Config of IKEv2. One way to say who we are: PSK, a name with a password, or a certificate.
type Config struct {
	Server             uni.Target // the port is not used: IKE has its own
	PSK                string
	Username, Password string // EAP-MSCHAPv2
	Cert, Key          string // PEM
	CA                 string // PEM, of the server; empty: those of the system
	Insecure           bool   // any certificate
	LocalID, RemoteID  string // empty: the name, and the server
	MTU                int
	Resolve            func(ctx context.Context, host string) ([]netip.Addr, error)
}

const (
	exInit   = 34
	exAuth   = 35
	exChild  = 36
	exInform = 37

	plSA      = 33
	plKE      = 34
	plIDi     = 35
	plIDr     = 36
	plCert    = 37
	plAuth    = 39
	plNonce   = 40
	plNotify  = 41
	plDelete  = 42
	plTSi     = 44
	plTSr     = 45
	plSK      = 46
	plConfig  = 47
	plEAP     = 48
	protoIKE  = 1
	protoESP  = 3
	flagBegan = 0x08 // of the side that has begun the IKE SA
	flagReply = 0x20

	noProposal     = 14
	invalidKE      = 17
	authFailed     = 24
	noMoreSAs      = 35
	initialContact = 16384
	natSource      = 16388
	natDestination = 16389
	cookieNotify   = 16390
	rekeySA        = 16393
	hashAlgorithms = 16431
)

// transforms: type, id, length of the key
const (
	trENCR  = 1
	trPRF   = 2
	trINTEG = 3
	trDH    = 4
	trESN   = 5

	encrCBC   = 12
	encrGCM16 = 20
)

var prfs = map[uint16]digest{2: sha1_96, 5: sha256_128, 6: sha384_192, 7: sha512_256}
var integs = map[uint16]digest{2: sha1_96, 12: sha256_128, 13: sha384_192, 14: sha512_256}

type transform struct {
	kind byte
	id   uint16
	key  uint16 // bits
}

type proposal struct {
	proto byte
	spi   []byte
	list  []transform
}

var ikeProposals = []proposal{
	{protoIKE, nil, []transform{{trENCR, encrGCM16, 256}, {trENCR, encrGCM16, 128}, {trPRF, 5, 0}, {trPRF, 6, 0}, {trPRF, 7, 0}, {trDH, groupX25519, 0}, {trDH, groupP256, 0}, {trDH, groupP384, 0}, {trDH, groupMODP2048, 0}}},
	{protoIKE, nil, []transform{{trENCR, encrCBC, 256}, {trENCR, encrCBC, 128}, {trPRF, 5, 0}, {trPRF, 6, 0}, {trPRF, 7, 0}, {trPRF, 2, 0}, {trINTEG, 12, 0}, {trINTEG, 13, 0}, {trINTEG, 14, 0}, {trINTEG, 2, 0}, {trDH, groupX25519, 0}, {trDH, groupP256, 0}, {trDH, groupP384, 0}, {trDH, groupMODP2048, 0}}},
}

var espProposals = []proposal{
	{protoESP, nil, []transform{{trENCR, encrGCM16, 256}, {trENCR, encrGCM16, 128}, {trESN, 0, 0}}},
	{protoESP, nil, []transform{{trENCR, encrCBC, 256}, {trENCR, encrCBC, 128}, {trINTEG, 12, 0}, {trINTEG, 13, 0}, {trINTEG, 14, 0}, {trINTEG, 2, 0}, {trESN, 0, 0}}},
}

func appendSA(list []proposal, spi []byte) (b []byte) {
	for i, p := range list {
		var body []byte
		for j, t := range p.list {
			more, size := byte(3), 8
			if j+1 == len(p.list) {
				more = 0
			}
			if t.key > 0 {
				size = 12
			}
			body = append(body, more, 0, 0, byte(size), t.kind, 0)
			body = binary.BigEndian.AppendUint16(body, t.id)
			if t.key > 0 {
				body = binary.BigEndian.AppendUint16(append(body, 0x80, 14), t.key)
			}
		}
		more := byte(2)
		if i+1 == len(list) {
			more = 0
		}
		b = append(b, more, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(8+len(spi)+len(body)))
		b = append(append(append(b, byte(i+1), p.proto, byte(len(spi)), byte(len(p.list))), spi...), body...)
	}
	return
}

func readSA(b []byte) (list []proposal, err error) {
	bad := errors.New("a proposal is damaged")
	for len(b) > 0 {
		if len(b) < 8 {
			return nil, bad
		}
		n, spi := int(binary.BigEndian.Uint16(b[2:])), int(b[6])
		if n < 8+spi || n > len(b) {
			return nil, bad
		}
		p := proposal{proto: b[5], spi: b[8 : 8+spi]}
		for t := b[8+spi : n]; len(t) > 0; {
			if len(t) < 8 {
				return nil, bad
			}
			size := int(binary.BigEndian.Uint16(t[2:]))
			if size < 8 || size > len(t) {
				return nil, bad
			}
			x := transform{kind: t[4], id: binary.BigEndian.Uint16(t[6:])}
			if size >= 12 && binary.BigEndian.Uint16(t[8:]) == 0x800e {
				x.key = binary.BigEndian.Uint16(t[10:])
			}
			p.list = append(p.list, x)
			t = t[size:]
		}
		list, b = append(list, p), b[n:]
	}
	return
}

// chosen is what has been agreed.
type chosen struct {
	suite
	prf   digest
	group uint16
	spi   []byte
	list  []transform
}

// pick takes the first of theirs that we have too.
func pick(theirs, ours []proposal) (*chosen, error) {
	for _, p := range theirs {
		for _, o := range ours {
			if c := match(p, o); c != nil {
				return c, nil
			}
		}
	}
	return nil, errors.New("the server has no cipher that is known here")
}

func match(p, o proposal) *chosen {
	if p.proto != o.proto {
		return nil
	}
	c := &chosen{spi: p.spi}
	have := map[byte]bool{}
	for _, t := range p.list {
		if have[t.kind] {
			continue
		}
		known := false
		for _, x := range o.list {
			known = known || x == t
		}
		if !known {
			continue
		}
		have[t.kind] = true
		c.list = append(c.list, t)
		switch t.kind {
		case trENCR:
			c.gcm, c.key = t.id == encrGCM16, int(t.key/8)
		case trPRF:
			c.prf = prfs[t.id]
		case trINTEG:
			c.check = integs[t.id]
		case trDH:
			c.group = t.id
		}
	}
	for _, t := range o.list {
		if !have[t.kind] && t.kind != trESN {
			return nil
		}
	}
	for _, t := range p.list { // a kind that we do not know at all, a group for a child for example
		if !have[t.kind] && t.id != 0 {
			return nil
		}
	}
	return c
}

// ---------- an IKE SA ----------

type ikeSA struct {
	began    bool // we have
	spiI     [8]byte
	spiR     [8]byte
	prf      digest
	d        []byte // SK_d
	pi, pr   []byte
	out, in  *sealer
	sent     uint32 // the number of our next request
	expected uint32 // the number of the next request of the server
	answered []byte // our last answer: the same request may come again
}

// prfPlus stretches a key (RFC 7296, 2.13).
func (d digest) prfPlus(key []byte, n int, seed ...[]byte) (out []byte) {
	var last []byte
	for i := byte(1); len(out) < n; i++ {
		last = d.mac(key, append(append([][]byte{last}, seed...), []byte{i})...)
		out = append(out, last...)
	}
	return out[:n]
}

func (sa *ikeSA) keys(c *chosen, seed, ni, nr []byte) error {
	sa.prf = c.prf
	key, check := c.key, c.check.key
	if c.gcm {
		key, check = key+saltSize, 0
	}
	n := c.prf.key
	m := c.prf.prfPlus(seed, 3*n+2*check+2*key, ni, nr, sa.spiI[:], sa.spiR[:])
	cut := func(size int) []byte { b := m[:size:size]; m = m[size:]; return b }
	sa.d = cut(n)
	ai, ar := cut(check), cut(check)
	ei, er := cut(key), cut(key)
	sa.pi, sa.pr = cut(n), cut(n)
	i, err := c.newSealer(ei, ai)
	if err != nil {
		return err
	}
	r, err := c.newSealer(er, ar)
	if err != nil {
		return err
	}
	if sa.out, sa.in = i, r; !sa.began {
		sa.out, sa.in = r, i
	}
	return nil
}

func (sa *ikeSA) head(kind, exchange, flags byte, id uint32, size int) []byte {
	b := append(append(make([]byte, 0, 28), sa.spiI[:]...), sa.spiR[:]...)
	if sa.began {
		flags |= flagBegan
	}
	b = append(b, kind, 0x20, exchange, flags)
	return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(b, id), uint32(size))
}

// message is a protected message.
func (sa *ikeSA) message(exchange, flags byte, id uint32, list []payload) []byte {
	plain := appendPayloads(nil, list)
	align := sa.out.align()
	pad := (align - (len(plain)+1)%align) % align
	plain = append(append(plain, make([]byte, pad)...), byte(pad))
	size := 4 + sa.out.ivSize() + len(plain) + sa.out.icvSize()
	b := sa.head(plSK, exchange, flags, id, 28+size)
	b = binary.BigEndian.AppendUint16(append(b, first(list), 0), uint16(size))
	return sa.out.seal(b, plain)
}

type message struct {
	exchange, flags byte
	id              uint32
	list            []payload
	raw             []byte
}

// read opens a message; protected: it was.
func (sa *ikeSA) read(p []byte) (m *message, protected bool, err error) {
	if len(p) < 28 || int(binary.BigEndian.Uint32(p[24:])) != len(p) || p[17]>>4 != 2 {
		return nil, false, errors.New("not a message of IKEv2")
	}
	if !bytes.Equal(p[:8], sa.spiI[:]) || sa.spiR != [8]byte{} && !bytes.Equal(p[8:16], sa.spiR[:]) {
		return nil, false, errors.New("a message of another session")
	}
	m = &message{exchange: p[18], flags: p[19], id: binary.BigEndian.Uint32(p[20:]), raw: bytes.Clone(p)}
	if (m.flags&flagBegan != 0) == sa.began {
		return nil, false, errors.New("our own message")
	}
	kind, at := p[16], 28
	for kind != 0 {
		if len(p) < at+4 {
			return nil, false, errors.New("a message is cut off")
		}
		n := int(binary.BigEndian.Uint16(p[at+2:]))
		if n < 4 || at+n > len(p) {
			return nil, false, errors.New("a message is damaged")
		}
		if kind == plSK {
			if sa.in == nil {
				return nil, false, errors.New("there is no key yet")
			}
			plain, ok := sa.in.open(at+4, p)
			if !ok || len(plain) == 0 || int(plain[len(plain)-1]) >= len(plain) {
				return nil, false, errors.New("a message cannot be opened")
			}
			plain = plain[:len(plain)-1-int(plain[len(plain)-1])]
			inner, err := readPayloads(p[at], plain)
			m.list = append(m.list, inner...)
			return m, true, err
		}
		m.list = append(m.list, payload{kind, p[at+4 : at+n]})
		kind, at = p[at], at+n
	}
	return m, false, nil
}

type notify struct {
	kind uint16
	spi  []byte
	data []byte
}

func (m *message) notifies() (out []notify) {
	for _, p := range m.list {
		if p.kind == plNotify && len(p.body) >= 4 && len(p.body) >= 4+int(p.body[1]) {
			n := 4 + int(p.body[1])
			out = append(out, notify{binary.BigEndian.Uint16(p.body[2:]), p.body[4:n], p.body[n:]})
		}
	}
	return
}

func (m *message) notified(kind uint16) *notify {
	for _, n := range m.notifies() {
		if n.kind == kind {
			return &n
		}
	}
	return nil
}

// failure is the first notification that is an error.
func (m *message) failure() error {
	for _, n := range m.notifies() {
		if n.kind >= 1<<14 {
			continue
		}
		switch n.kind {
		case authFailed:
			return refused("the server does not take the name, the password or the key")
		case noProposal:
			return refused("the server has no cipher that is known here")
		}
		return fmt.Errorf("the server refuses: error %d of IKEv2", n.kind)
	}
	return nil
}

func note(kind uint16, proto byte, spi, data []byte) payload {
	b := binary.BigEndian.AppendUint16([]byte{proto, byte(len(spi))}, kind)
	return payload{plNotify, append(append(b, spi...), data...)}
}

// ---------- the client ----------

type ikev2 struct {
	c     Config
	via   uni.Dialer
	roots *x509.CertPool
	pair  *tls.Certificate
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	x := &ikev2{c: c, via: via}
	fail := func(err error) (uni.Outbound, error) { return nil, fmt.Errorf("ikev2: %w", err) }
	if c.CA != "" {
		if x.roots = x509.NewCertPool(); !x.roots.AppendCertsFromPEM([]byte(c.CA)) {
			return fail(errors.New("the certificate of the CA cannot be read"))
		}
	}
	switch {
	case c.Cert != "" || c.Key != "":
		pair, err := tls.X509KeyPair([]byte(c.Cert), []byte(c.Key))
		if err != nil {
			return fail(fmt.Errorf("the certificate and the key: %w", err))
		}
		x.pair = &pair
	case c.PSK == "" && c.Username == "":
		return fail(errors.New("there is no key, no name and no certificate"))
	}
	return ipnet.New(ipnet.Config{Name: "ikev2", Connect: x.connect, Resolve: c.Resolve}), nil
}

type tunnel struct {
	*wire
	x   *ikev2
	mu  sync.Mutex // of sa
	sa  *ikeSA
	set ipnet.Settings
	due map[uint32]time.Time // our requests without an answer
}

func (t *tunnel) Settings() ipnet.Settings { return t.set }

func (t *tunnel) Send(p []byte) error {
	next := byte(nextIPv4)
	if len(p) > 0 && p[0]>>4 == 6 {
		next = nextIPv6
	}
	return t.send(next, p)
}

func random(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }

func (x *ikev2) connect(ctx context.Context, deliver func([]byte)) (_ ipnet.Tunnel, err error) {
	w, err := openWire(ctx, x.via, x.c.Server)
	if err != nil {
		return nil, err
	}
	t := &tunnel{wire: w, x: x, sa: &ikeSA{began: true}, due: map[uint32]time.Time{}}
	w.inside = func(next byte, p []byte) {
		if next == nextIPv4 || next == nextIPv6 {
			deliver(p)
		}
	}
	defer func() {
		if err != nil {
			w.end(err)
		}
	}()
	copy(t.sa.spiI[:], random(8))
	t.sa.spiI[0] |= 1
	ourNonce, theirNonce, hello, reply, err := t.init(ctx)
	if err != nil {
		return nil, err
	}
	if err = t.auth(ctx, ourNonce, theirNonce, hello, reply); err != nil {
		return nil, err
	}
	w.last = t.goodbye
	go t.listen()
	go t.live()
	return t, nil
}

// init makes the keys that protect everything else.
func (t *tunnel) init(ctx context.Context) (ni, nr, hello, reply []byte, err error) {
	sa := t.sa
	ni = random(32)
	var cookie []byte
	group := uint16(groupX25519)
	for range 5 {
		var ex *exchange
		if ex, err = newExchange(group); err != nil {
			return
		}
		list := []payload{
			{plSA, appendSA(ikeProposals, nil)},
			{plKE, append(binary.BigEndian.AppendUint16(nil, group), append([]byte{0, 0}, ex.public...)...)},
			{plNonce, ni},
			// wrong on purpose: the server then takes us for somebody behind a router, and packets go in UDP
			note(natSource, 0, nil, random(20)), note(natDestination, 0, nil, random(20)),
			note(hashAlgorithms, 0, nil, []byte{0, 2, 0, 3, 0, 4, 0, 5}),
		}
		if cookie != nil {
			list = append([]payload{note(cookieNotify, 0, nil, cookie)}, list...)
		}
		body := appendPayloads(nil, list)
		hello = append(sa.head(first(list), exInit, 0, 0, 28+len(body)), body...)
		var m *message
		err = t.ask(ctx, func() error { return t.tell(hello) }, func(p []byte) (bool, error) {
			got, _, err := sa.read(p)
			if err != nil || got.exchange != exInit || got.flags&flagReply == 0 {
				return false, nil
			}
			m = got
			return true, nil
		})
		if err != nil {
			return
		}
		if n := m.notified(cookieNotify); n != nil {
			cookie = bytes.Clone(n.data)
			continue
		}
		if n := m.notified(invalidKE); n != nil && len(n.data) >= 2 {
			group = binary.BigEndian.Uint16(n.data)
			continue
		}
		if err = m.failure(); err != nil {
			return
		}
		var offers []proposal
		if offers, err = readSA(find(m.list, plSA)); err != nil {
			return
		}
		var c *chosen
		if c, err = pick(offers, ikeProposals); err != nil {
			return
		}
		ke := find(m.list, plKE)
		nr = bytes.Clone(find(m.list, plNonce))
		if len(ke) < 4 || len(nr) < 16 || binary.BigEndian.Uint16(ke) != group || c.group != group {
			err = errors.New("the answer of the server is not whole")
			return
		}
		var secret []byte
		if secret, err = ex.finish(ke[4:]); err != nil {
			return
		}
		copy(sa.spiR[:], m.raw[8:16])
		seed := c.prf.mac(append(bytes.Clone(ni), nr...), secret)
		reply, sa.sent = m.raw, 1
		err = sa.keys(c, seed, ni, nr)
		return
	}
	err = errors.New("the server asks for something else again and again")
	return
}

// request sends one and waits for its answer; only while the tunnel is brought up.
func (t *tunnel) request(ctx context.Context, exchange byte, list []payload) (m *message, err error) {
	id := t.sa.sent
	t.sa.sent++
	b := t.sa.message(exchange, 0, id, list)
	err = t.ask(ctx, func() error { return t.tell(b) }, func(p []byte) (bool, error) {
		got, protected, err := t.sa.read(p)
		if err != nil || !protected || got.flags&flagReply == 0 || got.id != id {
			return false, nil
		}
		m = got
		return true, nil
	})
	return
}

func identity(s string) []byte {
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Is4() {
			return append([]byte{1, 0, 0, 0}, a.AsSlice()...)
		}
		return append([]byte{5, 0, 0, 0}, a.AsSlice()...)
	}
	kind := byte(2)
	if strings.Contains(s, "@") {
		kind = 3
	}
	return append([]byte{kind, 0, 0, 0}, strings.TrimPrefix(s, "@")...)
}

const (
	authRSA = 1
	authPSK = 2
	authSig = 14
)

var everyone = [][]byte{ // all addresses, all ports: the traffic of a child
	append([]byte{7, 0, 0, 16, 0, 0, 0xff, 0xff, 0, 0, 0, 0}, 0xff, 0xff, 0xff, 0xff),
	append(append([]byte{8, 0, 0, 40, 0, 0, 0xff, 0xff}, make([]byte, 16)...), bytes.Repeat([]byte{0xff}, 16)...),
}

func selectors() []byte { return append([]byte{2, 0, 0, 0}, bytes.Join(everyone, nil)...) }

func (t *tunnel) sharedAuth(key, message, nonce, id, p []byte) []byte {
	prf := t.sa.prf
	return append([]byte{authPSK, 0, 0, 0}, prf.mac(prf.mac(key, []byte("Key Pad for IKEv2")), message, nonce, prf.mac(p, id))...)
}

func (t *tunnel) auth(ctx context.Context, ni, nr, hello, reply []byte) error {
	c := &t.x.c
	me := c.LocalID
	if me == "" && t.x.pair != nil {
		if leaf := t.x.pair.Leaf; len(leaf.DNSNames) > 0 {
			me = leaf.DNSNames[0]
		} else if len(leaf.EmailAddresses) > 0 {
			me = leaf.EmailAddresses[0]
		} else {
			me = leaf.Subject.CommonName
		}
	}
	if me == "" {
		me = c.Username
	}
	if me == "" {
		me = "uniconnect"
	}
	idi := identity(me)
	spi := binary.BigEndian.AppendUint32(nil, newSPI())
	list := []payload{{plIDi, idi}}
	eap := false
	switch {
	case t.x.pair != nil:
		list = append(list, payload{plCert, append([]byte{4}, t.x.pair.Certificate[0]...)})
		sig, err := t.signed(hello, nr, idi)
		if err != nil {
			return err
		}
		list = append(list, payload{plAuth, sig})
	case c.PSK != "" && c.Username == "":
		list = append(list, payload{plAuth, t.sharedAuth([]byte(c.PSK), hello, nr, idi, t.sa.pi)})
	default:
		eap = true
	}
	if c.RemoteID != "" {
		list = append(list, payload{plIDr, identity(c.RemoteID)})
	}
	list = append(list,
		payload{plConfig, []byte{1, 0, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 8, 0, 0, 0, 10, 0, 0}}, // an address and a DNS server of each kind, please
		payload{plSA, appendSA(espProposals, spi)}, payload{plTSi, selectors()}, payload{plTSr, selectors()})
	if !eap {
		list = append(list, note(initialContact, 0, nil, nil))
	}
	m, err := t.request(ctx, exAuth, list)
	if err != nil {
		return err
	}
	if err := m.failure(); err != nil && find(m.list, plAuth) == nil {
		return err
	}
	idr := bytes.Clone(find(m.list, plIDr))
	proof := find(m.list, plAuth)
	switch {
	case len(idr) < 4:
		return errors.New("the server does not say who it is")
	case proof == nil && !eap:
		return errors.New("the server proves nothing")
	case proof != nil:
		if err := t.proven(m, proof, reply, ni, idr); err != nil {
			return err
		}
	}
	if eap {
		if m, err = t.eap(ctx, m, hello, reply, ni, nr, idi, idr, proof != nil); err != nil {
			return err
		}
	}
	if err := m.failure(); err != nil {
		return err
	}
	return t.first(m, ni, nr, spi)
}

// proven checks that the server is who it says it is.
func (t *tunnel) proven(m *message, proof, reply, ni, idr []byte) error {
	if len(proof) < 5 {
		return errors.New("the proof of the server is too short")
	}
	c := &t.x.c
	if proof[0] == authPSK {
		if c.PSK == "" || !bytes.Equal(proof, t.sharedAuth([]byte(c.PSK), reply, ni, idr, t.sa.pr)) {
			return refused("the server does not know the shared key")
		}
		return nil
	}
	if c.PSK != "" && c.Username == "" {
		return refused("the server proves itself with a certificate, and a shared key is expected")
	}
	var chain []*x509.Certificate
	for _, p := range m.list {
		if p.kind == plCert && len(p.body) > 1 && p.body[0] == 4 {
			if cert, err := x509.ParseCertificate(p.body[1:]); err == nil {
				chain = append(chain, cert)
			}
		}
	}
	if len(chain) == 0 {
		return refused("the server has sent no certificate")
	}
	leaf := chain[0]
	if !c.Insecure {
		middle := x509.NewCertPool()
		for _, x := range chain[1:] {
			middle.AddCert(x)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: t.x.roots, Intermediates: middle, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			return refused("the certificate of the server: %w", err)
		}
		want := c.RemoteID
		if want == "" {
			if want = c.Server.Host; want == "" {
				want = c.Server.IP.String()
			}
		}
		if leaf.VerifyHostname(want) != nil && leaf.Subject.CommonName != want {
			return refused("the certificate of the server is of %q, not of %q", leaf.Subject.CommonName, want)
		}
	}
	octets := bytes.Join([][]byte{reply, ni, t.sa.prf.mac(t.sa.pr, idr)}, nil)
	if err := verify(leaf.PublicKey, proof[0], proof[4:], octets); err != nil {
		return refused("the signature of the server: %w", err)
	}
	return nil
}

var oids = map[string]crypto.Hash{
	"1.2.840.113549.1.1.5": crypto.SHA1, "1.2.840.113549.1.1.11": crypto.SHA256, "1.2.840.113549.1.1.12": crypto.SHA384, "1.2.840.113549.1.1.13": crypto.SHA512,
	"1.2.840.10045.4.3.2": crypto.SHA256, "1.2.840.10045.4.3.3": crypto.SHA384, "1.2.840.10045.4.3.4": crypto.SHA512,
	"2.16.840.1.101.3.4.2.1": crypto.SHA256, "2.16.840.1.101.3.4.2.2": crypto.SHA384, "2.16.840.1.101.3.4.2.3": crypto.SHA512,
}

const (
	oidPSS     = "1.2.840.113549.1.1.10"
	oidEd25519 = "1.3.101.112"
)

// verify checks a signature of one of the kinds of RFC 7296 and RFC 7427.
func verify(key crypto.PublicKey, method byte, sig, text []byte) error {
	wrong := errors.New("it is wrong")
	sum := func(h crypto.Hash) []byte { x := h.New(); x.Write(text); return x.Sum(nil) }
	raw := func(h crypto.Hash) error { // two numbers one after another
		k, ok := key.(*ecdsa.PublicKey)
		if n := len(sig) / 2; !ok || !ecdsa.Verify(k, sum(h), new(big.Int).SetBytes(sig[:n]), new(big.Int).SetBytes(sig[n:])) {
			return wrong
		}
		return nil
	}
	switch method {
	case authRSA:
		k, ok := key.(*rsa.PublicKey)
		if !ok || rsa.VerifyPKCS1v15(k, crypto.SHA1, sum(crypto.SHA1), sig) != nil {
			return wrong
		}
		return nil
	case 9:
		return raw(crypto.SHA256)
	case 10:
		return raw(crypto.SHA384)
	case 11:
		return raw(crypto.SHA512)
	case authSig:
	default:
		return fmt.Errorf("its kind %d is not known", method)
	}
	if len(sig) < 1 || len(sig) < 1+int(sig[0]) {
		return wrong
	}
	var a pkix.AlgorithmIdentifier
	if _, err := asn1.Unmarshal(sig[1:1+int(sig[0])], &a); err != nil {
		return err
	}
	sig = sig[1+int(sig[0]):]
	name := a.Algorithm.String()
	h := oids[name]
	if name == oidPSS {
		h = crypto.SHA1
		var p struct {
			Hash pkix.AlgorithmIdentifier `asn1:"explicit,tag:0,optional"`
			Rest asn1.RawValue            `asn1:"optional"`
		}
		if _, err := asn1.Unmarshal(a.Parameters.FullBytes, &p); err == nil && p.Hash.Algorithm != nil {
			h = oids[p.Hash.Algorithm.String()]
		}
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		if h == 0 || h == crypto.SHA1 {
			return errors.New("its digest is not known or too weak")
		}
		if name == oidPSS {
			if rsa.VerifyPSS(k, h, sum(h), sig, nil) != nil {
				return wrong
			}
			return nil
		}
		if rsa.VerifyPKCS1v15(k, h, sum(h), sig) != nil {
			return wrong
		}
		return nil
	case *ecdsa.PublicKey:
		if h == 0 || !ecdsa.VerifyASN1(k, sum(h), sig) {
			return wrong
		}
		return nil
	case ed25519.PublicKey:
		if name != oidEd25519 || !ed25519.Verify(k, text, sig) {
			return wrong
		}
		return nil
	}
	return errors.New("the key of the certificate is not known")
}

// signed proves with our certificate who we are.
func (t *tunnel) signed(hello, nr, idi []byte) ([]byte, error) {
	octets := bytes.Join([][]byte{hello, nr, t.sa.prf.mac(t.sa.pi, idi)}, nil)
	oid := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11} // RSA with SHA-256
	a := pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.NullRawValue}
	var opts crypto.SignerOpts = crypto.SHA256
	sum := sha256.Sum256(octets)
	text := sum[:]
	signer, ok := t.x.pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("this key cannot sign")
	}
	switch signer.Public().(type) {
	case *rsa.PublicKey:
	case *ecdsa.PublicKey:
		a = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}
	case ed25519.PublicKey:
		a, opts, text = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 101, 112}}, crypto.Hash(0), octets
	default:
		return nil, errors.New("the kind of the key is not known")
	}
	sig, err := signer.Sign(rand.Reader, text, opts)
	if err != nil {
		return nil, err
	}
	der, err := asn1.Marshal(a)
	if err != nil {
		return nil, err
	}
	return append(append([]byte{authSig, 0, 0, 0, byte(len(der))}, der...), sig...), nil
}

// ---------- a name and a password ----------

const (
	eapRequest  = 1
	eapResponse = 2
	eapSuccess  = 3
	eapFailure  = 4

	eapIdentity = 1
	eapNak      = 3
	eapMSCHAP   = 26
)

// eap says the name and the password, and then both sides prove that they know what has come out of it.
func (t *tunnel) eap(ctx context.Context, m *message, hello, reply, ni, nr, idi, idr []byte, proven bool) (*message, error) {
	c := &t.x.c
	auth := &mschap{name: c.Username, password: c.Password}
	known := false // the server has shown that it knows the password
	for range 12 {
		e := find(m.list, plEAP)
		if len(e) < 4 {
			if err := m.failure(); err != nil {
				return nil, err
			}
			return nil, errors.New("the server does not ask for the name and the password")
		}
		id := e[1]
		answer := func(kind byte, data []byte) []byte {
			b := binary.BigEndian.AppendUint16([]byte{eapResponse, id}, uint16(5+len(data)))
			return append(append(b, kind), data...)
		}
		var say []byte
		switch {
		case e[0] == eapFailure:
			return nil, refused("the server does not take the name and the password")
		case e[0] == eapSuccess:
			if !known {
				return nil, refused("the server has let in without proving that it knows the password")
			}
			if !proven && !c.Insecure {
				return nil, refused("the server has not proved who it is with a certificate")
			}
			msk := auth.key()
			last, err := t.request(ctx, exAuth, []payload{{plAuth, t.sharedAuth(msk, hello, nr, idi, t.sa.pi)}})
			if err != nil {
				return nil, err
			}
			if err := last.failure(); err != nil && find(last.list, plAuth) == nil {
				return nil, err
			}
			if !bytes.Equal(find(last.list, plAuth), t.sharedAuth(msk, reply, ni, idr, t.sa.pr)) {
				return nil, refused("the server does not know the password itself")
			}
			return last, nil
		case e[0] != eapRequest || len(e) < 5:
			return nil, errors.New("a message of EAP is damaged")
		case e[4] == eapIdentity:
			say = answer(eapIdentity, []byte(c.Username))
		case e[4] == eapMSCHAP && len(e) >= 9:
			switch data := e[5:]; data[0] {
			case 1: // the challenge
				if len(data) < 5+16 || data[4] != 16 {
					return nil, errors.New("the challenge of the server is damaged")
				}
				value := auth.respond(data[5:21])
				b := binary.BigEndian.AppendUint16([]byte{2, data[1]}, uint16(5+len(value)+len(c.Username)))
				b = append(append(append(b, byte(len(value))), value...), c.Username...)
				say = answer(eapMSCHAP, b)
			case 3: // it is right
				if err := auth.check(data[4:]); err != nil {
					return nil, refused("%w", err)
				}
				known = true
				say = answer(eapMSCHAP, []byte{3})
			default:
				return nil, refused("the server does not take the name and the password")
			}
		default:
			say = answer(eapNak, []byte{eapMSCHAP}) // another way, please
		}
		var err error
		if m, err = t.request(ctx, exAuth, []payload{{plEAP, say}}); err != nil {
			return nil, err
		}
	}
	return nil, refused("the server asks for more and more")
}

// ---------- the first child and the address ----------

func (t *tunnel) first(m *message, ni, nr, spi []byte) error {
	offers, err := readSA(find(m.list, plSA))
	if err != nil {
		return err
	}
	c, err := pick(offers, espProposals)
	if err != nil {
		return err
	}
	if len(c.spi) != 4 {
		return errors.New("the server has given no number for the packets")
	}
	k, err := newChild(c.suite, t.sa.prf.prfPlus(t.sa.d, 2*c.size(), ni, nr), true, binary.BigEndian.Uint32(c.spi), binary.BigEndian.Uint32(spi))
	if err != nil {
		return err
	}
	b := find(m.list, plConfig)
	if len(b) < 4 {
		return errors.New("the server has given no address")
	}
	for b = b[4:]; len(b) >= 4; {
		kind, n := binary.BigEndian.Uint16(b)&0x7fff, int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+n {
			break
		}
		v := b[4 : 4+n]
		switch {
		case kind == 1 && n == 4:
			t.set.Addresses = append(t.set.Addresses, netip.PrefixFrom(netip.AddrFrom4([4]byte(v)), 32))
		case kind == 8 && n >= 16:
			t.set.Addresses = append(t.set.Addresses, netip.PrefixFrom(netip.AddrFrom16([16]byte(v)), 128))
		}
		b = b[4+n:]
	}
	t.set.MTU = 1380
	if t.x.c.MTU > 0 {
		t.set.MTU = min(t.set.MTU, t.x.c.MTU)
	}
	t.use(k)
	return nil
}

// ---------- the life of the tunnel ----------

func (t *tunnel) goodbye() {
	t.mu.Lock()
	defer t.mu.Unlock()
	_ = t.tell(t.sa.message(exInform, 0, t.sa.sent, []payload{{plDelete, []byte{protoIKE, 0, 0, 0}}}))
}

// live keeps the way through NAT open and notices that the server is not there any more.
func (t *tunnel) live() {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	var kept, asked time.Time
	tries := 0
	for {
		select {
		case <-t.done:
			return
		case now := <-tick.C:
			if now.Sub(kept) >= natEvery {
				kept = now
				_, _ = t.pc.WriteTo([]byte{0xff}, t.to(portNAT))
			}
			if now.Sub(time.Unix(0, t.heard.Load())) < 30*time.Second {
				tries = 0
				continue
			}
			if now.Sub(asked) < 5*time.Second {
				continue
			}
			if tries++; tries > 5 {
				t.end(errSilent)
				return
			}
			asked = now
			t.mu.Lock()
			_ = t.tell(t.sa.message(exInform, 0, t.sa.sent, nil)) // the same number until it is answered
			t.mu.Unlock()
		}
	}
}

// listen answers the requests of the server: whether we are here, new keys, the end.
func (t *tunnel) listen() {
	for {
		select {
		case <-t.done:
			return
		case p := <-t.talk:
			if err := t.hear(p); err != nil {
				t.end(err)
				return
			}
		}
	}
}

func (t *tunnel) hear(p []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	sa := t.sa
	m, protected, err := sa.read(p)
	if err != nil || !protected {
		return nil
	}
	t.heard.Store(time.Now().UnixNano())
	if m.flags&flagReply != 0 {
		if m.id == sa.sent {
			sa.sent++
		}
		return nil
	}
	if m.id+1 == sa.expected && sa.answered != nil {
		_ = t.tell(sa.answered)
		return nil
	}
	if m.id != sa.expected {
		return nil
	}
	sa.expected++
	var list []payload
	var end error
	next := sa
	switch m.exchange {
	case exInform:
		for _, x := range m.list {
			if x.kind != plDelete || len(x.body) < 4 {
				continue
			}
			if x.body[0] == protoIKE {
				end = errors.New("the server has ended the session")
				continue
			}
			var ours []byte
			for b := x.body[4:]; len(b) >= 4; b = b[4:] {
				spi := binary.BigEndian.Uint32(b)
				t.wire.mu.Lock()
				for in, c := range t.children {
					if c.spiOut != spi {
						continue
					}
					ours = binary.BigEndian.AppendUint32(ours, in)
					delete(t.children, in)
					if t.current.Load() == c {
						end = errors.New("the server has ended the session")
					}
				}
				t.wire.mu.Unlock()
			}
			if len(ours) > 0 {
				list = append(list, payload{plDelete, append([]byte{protoESP, 4, 0, byte(len(ours) / 4)}, ours...)})
			}
		}
	case exChild:
		if list, next, err = t.renew(m); err != nil {
			list, next = []payload{note(noProposal, 0, nil, nil)}, sa
		}
	default:
		list = []payload{note(noMoreSAs, 0, nil, nil)}
	}
	sa.answered = sa.message(m.exchange, flagReply, m.id, list)
	_ = t.tell(sa.answered)
	if t.sa = next; next != sa {
		// the old one ends with a request of the server, which may still come: it is not answered, and that is no harm
		return nil
	}
	return end
}

// renew answers a request for new keys, of the packets or of the talk itself.
func (t *tunnel) renew(m *message) ([]payload, *ikeSA, error) {
	offers, err := readSA(find(m.list, plSA))
	if err != nil {
		return nil, nil, err
	}
	theirs, ours := bytes.Clone(find(m.list, plNonce)), random(32)
	if len(offers) == 0 || len(theirs) < 16 {
		return nil, nil, errors.New("the request is not whole")
	}
	var secret []byte
	var answer []payload
	share := func(group uint16) error {
		ke := find(m.list, plKE)
		if len(ke) < 4 || binary.BigEndian.Uint16(ke) != group {
			return errors.New("another group is needed")
		}
		ex, err := newExchange(group)
		if err != nil {
			return err
		}
		if secret, err = ex.finish(ke[4:]); err != nil {
			return err
		}
		answer = []payload{{plKE, append(append(binary.BigEndian.AppendUint16(nil, group), 0, 0), ex.public...)}}
		return nil
	}
	if offers[0].proto == protoIKE {
		c, err := pick(offers, ikeProposals)
		if err != nil || len(c.spi) != 8 {
			return nil, nil, errors.New("no cipher")
		}
		if err := share(c.group); err != nil {
			return nil, nil, err
		}
		sa := &ikeSA{began: false, spiI: [8]byte(c.spi)}
		copy(sa.spiR[:], random(8))
		sa.spiR[0] |= 1
		if err := sa.keys(c, t.sa.prf.mac(t.sa.d, secret, theirs, ours), theirs, ours); err != nil {
			return nil, nil, err
		}
		return append([]payload{{plSA, appendSA([]proposal{{protoIKE, nil, c.list}}, sa.spiR[:])}, {plNonce, ours}}, answer...), sa, nil
	}
	old := m.notified(rekeySA)
	if old == nil {
		return []payload{note(noMoreSAs, 0, nil, nil)}, t.sa, nil // one pair is enough
	}
	// a group may be there for new secrecy: the child then has a secret of its own
	with := make([]proposal, 0, 2*len(espProposals))
	for _, p := range espProposals {
		more := proposal{protoESP, nil, append(append([]transform{}, p.list...), transform{trDH, groupX25519, 0}, transform{trDH, groupP256, 0}, transform{trDH, groupP384, 0}, transform{trDH, groupMODP2048, 0})}
		if find(m.list, plKE) != nil {
			with = append(with, more)
		} else {
			with = append(with, p)
		}
	}
	c, err := pick(offers, with)
	if err != nil || len(c.spi) != 4 {
		return nil, nil, errors.New("no cipher")
	}
	if c.group != 0 {
		if err := share(c.group); err != nil {
			return nil, nil, err
		}
	}
	spi := newSPI()
	k, err := newChild(c.suite, t.sa.prf.prfPlus(t.sa.d, 2*c.size(), secret, theirs, ours), false, binary.BigEndian.Uint32(c.spi), spi)
	if err != nil {
		return nil, nil, err
	}
	t.use(k)
	list := append([]payload{{plSA, appendSA([]proposal{{protoESP, nil, c.list}}, binary.BigEndian.AppendUint32(nil, spi))}, {plNonce, ours}}, answer...)
	return append(list, payload{plTSi, bytes.Clone(find(m.list, plTSi))}, payload{plTSr, bytes.Clone(find(m.list, plTSr))}), t.sa, nil // the same traffic as before
}
