package ipsec

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/ipnet"
)

// L2TP (RFC 2661) inside of IPsec, and PPP (RFC 1661) inside of that: the way of old office routers. All of the secrecy comes
// from IPsec, so without a shared key there is no tunnel.

type L2TPConfig struct {
	Server             uni.Target
	PSK                string
	Username, Password string
	MTU                int
	Resolve            func(ctx context.Context, host string) ([]netip.Addr, error)
}

type l2tp struct {
	c   L2TPConfig
	via uni.Dialer
}

func NewL2TP(c L2TPConfig, via uni.Dialer) (uni.Outbound, error) {
	switch {
	case c.PSK == "":
		return nil, errors.New("l2tp: there is no shared key: without IPsec everybody could read it")
	case c.Username == "":
		return nil, errors.New("l2tp: there is no name")
	}
	x := &l2tp{c, via}
	return ipnet.New(ipnet.Config{Name: "l2tp", Connect: x.connect, Resolve: c.Resolve}), nil
}

const (
	msgSCCRQ   = 1
	msgSCCRP   = 2
	msgSCCCN   = 3
	msgStop    = 4
	msgHello   = 6
	msgICRQ    = 10
	msgICRP    = 11
	msgICCN    = 12
	msgCDN     = 14
	avpMessage = 0
	avpResult  = 1

	pppIPv4 = 0x0021
	pppIPCP = 0x8021
	pppLCP  = 0xc021
	pppPAP  = 0xc023
	pppCHAP = 0xc223
)

type call struct {
	*wire
	x       *l2tp
	keys    *isakmp
	deliver func([]byte)
	set     ipnet.Settings

	mu             sync.Mutex
	tunnel, ours   uint16 // their number of the tunnel, and ours
	session, mine  uint16
	ns, nr         uint16
	waiting        []*control // not confirmed yet
	messages       chan avps
	ppp            chan frame
	magic          []byte
	auth           *mschap
	lcpOurs, lcpIs bool // our options are taken, theirs are
	lcpAuth        int  // the kind of CHAP that the server wants
	login          uint16
	id             byte
	address        netip.Addr
	ipOurs, ipIs   bool
	loggedIn       bool
}

type control struct {
	n     uint16
	body  []byte
	last  time.Time
	tries int
}

type frame struct {
	proto uint16
	body  []byte
}

type avps map[uint16][]byte

func (a avps) number(kind uint16) uint16 {
	if b := a[kind]; len(b) >= 2 {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

func avp(b []byte, kind uint16, value []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, 0x8000|uint16(6+len(value)))
	b = binary.BigEndian.AppendUint16(append(b, 0, 0), kind)
	return append(b, value...)
}

func short(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }

func (c *call) Settings() ipnet.Settings { return c.set }

func (c *call) Send(p []byte) error {
	if len(p) == 0 || p[0]>>4 != 4 {
		return nil // PPP has only got an address of IPv4 here
	}
	return c.data(pppIPv4, p)
}

// datagram puts UDP of the port of L2TP around it.
func (c *call) datagram(p []byte) error {
	b := []byte{1701 >> 8, 1701 & 0xff, 1701 >> 8, 1701 & 0xff}
	b = binary.BigEndian.AppendUint16(b, uint16(8+len(p)))
	return c.wire.send(nextUDP, append(append(b, 0, 0), p...)) // the packet has a better check than that of UDP
}

func (c *call) data(proto uint16, p []byte) error {
	b := binary.BigEndian.AppendUint16([]byte{0, 2}, c.tunnel)
	b = binary.BigEndian.AppendUint16(b, c.session)
	b = binary.BigEndian.AppendUint16(append(b, 0xff, 3), proto)
	return c.datagram(append(b, p...))
}

// header of a control message; under mu.
func (c *call) header(session, ns uint16, size int) []byte {
	b := binary.BigEndian.AppendUint16([]byte{0xc8, 2}, uint16(12+size))
	for _, v := range []uint16{c.tunnel, session, ns, c.nr} {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	return b
}

func (c *call) ask(session uint16, kind uint16, body []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	body = append(avp(nil, avpMessage, short(kind)), body...)
	m := &control{n: c.ns, last: time.Now()}
	m.body = append(short(session), body...)
	c.ns++
	c.waiting = append(c.waiting, m)
	_ = c.datagram(append(c.header(session, m.n, len(body)), body...))
}

// tick sends again what nobody has confirmed.
func (c *call) tick() {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	var kept, hello time.Time
	for {
		select {
		case <-c.done:
			return
		case now := <-t.C:
			c.mu.Lock()
			for _, m := range c.waiting {
				if now.Sub(m.last) < time.Second<<min(m.tries, 3) {
					continue
				}
				if m.last, m.tries = now, m.tries+1; m.tries > 7 {
					c.mu.Unlock()
					c.end(errSilent)
					return
				}
				_ = c.datagram(append(c.header(binary.BigEndian.Uint16(m.body), m.n, len(m.body)-2), m.body[2:]...))
			}
			quiet := len(c.waiting) == 0 && now.Sub(time.Unix(0, c.heard.Load())) > 30*time.Second
			c.mu.Unlock()
			if quiet && now.Sub(hello) > 30*time.Second {
				hello = now
				c.ask(0, msgHello, nil) // whether the server is still there
			}
			if now.Sub(kept) >= natEvery {
				kept = now
				_, _ = c.pc.WriteTo([]byte{0xff}, c.to(portNAT))
			}
		}
	}
}

// packet takes what has come out of IPsec.
func (c *call) packet(next byte, p []byte) {
	if next != nextUDP || len(p) < 8+6 {
		return
	}
	p = p[8:]
	flags := binary.BigEndian.Uint16(p)
	p = p[2:]
	take := func() (v uint16, ok bool) {
		if len(p) < 2 {
			return 0, false
		}
		v, p = binary.BigEndian.Uint16(p), p[2:]
		return v, true
	}
	if flags&0x4000 != 0 {
		n, ok := take()
		if !ok || int(n) < 4 || int(n)-4 > len(p) {
			return
		}
		p = p[:n-4]
	}
	tunnel, ok1 := take()
	session, ok2 := take()
	if !ok1 || !ok2 || tunnel != c.ours {
		return
	}
	var ns, nr uint16
	if flags&0x0800 != 0 {
		ns, _ = take()
		if v, ok := take(); ok {
			nr = v
		} else {
			return
		}
	}
	if flags&0x8000 == 0 {
		if flags&0x0200 != 0 {
			skip, ok := take()
			if !ok || int(skip) > len(p) {
				return
			}
			p = p[skip:]
		}
		if session == c.mine {
			c.frame(p)
		}
		return
	}
	c.mu.Lock()
	for len(c.waiting) > 0 && int16(nr-c.waiting[0].n) > 0 {
		c.waiting = c.waiting[1:]
	}
	if len(p) == 0 { // only a confirmation
		c.mu.Unlock()
		return
	}
	fresh := ns == c.nr
	if fresh {
		c.nr++
	}
	_ = c.datagram(c.header(0, c.ns, 0)) // confirmed
	c.mu.Unlock()
	if !fresh {
		return
	}
	list := avps{}
	for len(p) >= 6 {
		n := int(binary.BigEndian.Uint16(p) & 0x3ff)
		if n < 6 || n > len(p) {
			return
		}
		if binary.BigEndian.Uint16(p[2:]) == 0 { // of nobody in particular
			list[binary.BigEndian.Uint16(p[4:])] = bytes.Clone(p[6:n])
		}
		p = p[n:]
	}
	switch list.number(avpMessage) {
	case msgStop, msgCDN:
		why := ""
		if r := list[avpResult]; len(r) > 4 {
			why = ": " + strings.ToValidUTF8(string(r[4:]), "")
		}
		go c.end(errors.New("the server has ended the session" + why))
	case msgHello:
	default:
		select {
		case c.messages <- list:
		default:
		}
	}
}

// frame takes a frame of PPP.
func (c *call) frame(p []byte) {
	if len(p) >= 2 && p[0] == 0xff && p[1] == 3 {
		p = p[2:]
	}
	if len(p) < 2 {
		return
	}
	proto := uint16(p[0])
	if p = p[1:]; proto&1 == 0 {
		proto, p = proto<<8|uint16(p[0]), p[1:]
	}
	if proto == pppIPv4 {
		c.deliver(p)
		return
	}
	select {
	case c.ppp <- frame{proto, bytes.Clone(p)}:
	default:
	}
}

func (x *l2tp) connect(ctx context.Context, deliver func([]byte)) (_ ipnet.Tunnel, err error) {
	w, err := openWire(ctx, x.via, x.c.Server)
	if err != nil {
		return nil, err
	}
	number := func() uint16 { return binary.BigEndian.Uint16(random(2)) | 1 }
	c := &call{wire: w, x: x, deliver: deliver, ours: number(), mine: number(), messages: make(chan avps, 8), ppp: make(chan frame, 32), magic: random(4),
		auth: &mschap{name: x.c.Username, password: x.c.Password}, keys: &isakmp{w: w, psk: []byte(x.c.PSK)}}
	w.inside = c.packet
	defer func() {
		if err != nil {
			w.end(err)
		}
	}()
	if err = c.keys.phase1(ctx); err != nil {
		return nil, fmt.Errorf("IPsec: %w", err)
	}
	server := []byte{0, 0, 0, 0}
	if a := x.c.Server.IP.Unmap(); a.Is4() {
		server = a.AsSlice()
	}
	if err = c.keys.phase2(ctx, server); err != nil {
		return nil, fmt.Errorf("IPsec: %w", err)
	}
	go c.keys.listen()
	go c.tick()
	expect := func(kind uint16) (avps, error) {
		for {
			select {
			case m := <-c.messages:
				if m.number(avpMessage) == kind {
					return m, nil
				}
			case <-c.done:
				return nil, c.err
			case <-ctx.Done():
				return nil, errSilent
			}
		}
	}
	c.ask(0, msgSCCRQ, avp(avp(avp(avp(avp(nil, 2, []byte{1, 0}), 3, []byte{0, 0, 0, 3}), 7, []byte("uniconnect")), 9, short(c.ours)), 10, short(8)))
	m, err := expect(msgSCCRP)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.tunnel = m.number(9)
	c.mu.Unlock()
	c.ask(0, msgSCCCN, nil)
	c.ask(0, msgICRQ, avp(avp(nil, 14, short(c.mine)), 15, random(4)))
	if m, err = expect(msgICRP); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.session = m.number(14)
	c.mu.Unlock()
	c.ask(c.session, msgICCN, avp(avp(nil, 24, []byte{5, 0xf5, 0xe1, 0}), 19, []byte{0, 0, 0, 1}))
	if err = c.negotiate(ctx); err != nil {
		return nil, err
	}
	c.set = ipnet.Settings{Addresses: []netip.Prefix{netip.PrefixFrom(c.address, 32)}, MTU: 1320}
	if x.c.MTU > 0 {
		c.set.MTU = min(c.set.MTU, x.c.MTU)
	}
	w.last = func() {
		c.ask(c.session, msgCDN, avp(avp(nil, avpResult, short(3)), 14, short(c.mine)))
		c.ask(0, msgStop, avp(avp(nil, avpResult, short(6)), 9, short(c.ours)))
		c.keys.inform([]payload{{p1Delete, append(append([]byte{0, 0, 0, 1, protoIKE, 16, 0, 1}, c.keys.ci[:]...), c.keys.cr[:]...)}})
	}
	go func() { // the server goes on asking now and then
		for {
			select {
			case <-c.done:
				return
			case f := <-c.ppp:
				if err := c.step(f); err != nil {
					c.end(err)
					return
				}
			}
		}
	}()
	return c, nil
}

// ---------- PPP ----------

const (
	confRequest  = 1
	confAck      = 2
	confNak      = 3
	confReject   = 4
	termRequest  = 5
	termAck      = 6
	protoReject  = 8
	echoRequest  = 9
	echoReply    = 10
	optMRU       = 1
	optACCM      = 2
	optAuth      = 3
	optMagic     = 5
	chapMSv2     = 0x81
	mostReceive  = 1400
	pppPatience  = 3 * time.Second
	pppFirst     = 300 * time.Millisecond // a server that is only starting this part does not hear the first words
	addressOfPPP = 3
)

func (c *call) say(proto uint16, code, id byte, body []byte) {
	b := binary.BigEndian.AppendUint16([]byte{code, id}, uint16(4+len(body)))
	_ = c.data(proto, append(b, body...))
}

func (c *call) propose() {
	c.id++
	if !c.lcpOurs {
		c.say(pppLCP, confRequest, c.id, append([]byte{optMRU, 4, mostReceive >> 8, mostReceive & 0xff, optMagic, 6}, c.magic...))
	} else if c.loggedIn && !c.ipOurs {
		a := netip.IPv4Unspecified()
		if c.address.IsValid() {
			a = c.address
		}
		c.say(pppIPCP, confRequest, c.id, append([]byte{addressOfPPP, 6}, a.AsSlice()...))
	}
}

// negotiate goes on until there is an address.
func (c *call) negotiate(ctx context.Context) error {
	wait := pppFirst
	again := time.NewTimer(wait)
	defer again.Stop()
	c.propose()
	for !(c.ipOurs && c.ipIs) {
		select {
		case f := <-c.ppp:
			if err := c.step(f); err != nil {
				return err
			}
		case <-again.C:
			c.id-- // the same words once more: an answer to either of them will do
			c.propose()
			wait = min(2*wait, pppPatience)
			again.Reset(wait)
		case <-c.done:
			return c.err
		case <-ctx.Done():
			return errSilent
		}
	}
	if !c.address.Is4() || c.address.IsUnspecified() {
		return errors.New("the server has given no address")
	}
	return nil
}

func options(b []byte) (list [][]byte) {
	for len(b) >= 2 && int(b[1]) >= 2 && int(b[1]) <= len(b) {
		list = append(list, b[:b[1]])
		b = b[b[1]:]
	}
	return
}

var wrongPassword = "the server does not take the name and the password"

func (c *call) step(f frame) error {
	if len(f.body) < 4 {
		return nil
	}
	code, id, size := f.body[0], f.body[1], int(binary.BigEndian.Uint16(f.body[2:]))
	if size < 4 || size > len(f.body) {
		return nil
	}
	body := f.body[4:size]
	switch f.proto {
	case pppLCP:
		return c.lcp(code, id, body)
	case pppCHAP:
		switch code {
		case 1: // the challenge
			if len(body) < 1 || len(body) < 1+int(body[0]) {
				return nil
			}
			value := body[1 : 1+int(body[0])]
			var answer []byte
			if len(value) == 16 && c.lcpAuth == chapMSv2 {
				answer = c.auth.respond(value)
			} else {
				sum := md5.Sum(append(append([]byte{id}, c.x.c.Password...), value...))
				answer = sum[:]
			}
			c.say(pppCHAP, 2, id, append(append([]byte{byte(len(answer))}, answer...), c.x.c.Username...))
		case 3:
			if c.lcpAuth == chapMSv2 {
				if err := c.auth.check(body); err != nil {
					return refused("%w", err)
				}
			}
			c.in()
		case 4:
			return refused("%s", wrongPassword)
		}
	case pppPAP:
		if code == 2 {
			c.in()
		} else if code == 3 {
			return refused("%s", wrongPassword)
		}
	case pppIPCP:
		switch code {
		case confRequest:
			var no []byte
			for _, o := range options(body) {
				if o[0] != addressOfPPP {
					no = append(no, o...)
				}
			}
			if no != nil {
				c.say(pppIPCP, confReject, id, no)
				return nil
			}
			c.say(pppIPCP, confAck, id, body)
			c.ipIs = true
		case confAck:
			c.ipOurs = c.address.IsValid()
		case confNak:
			for _, o := range options(body) {
				if o[0] == addressOfPPP && len(o) == 6 {
					c.address = netip.AddrFrom4([4]byte(o[2:]))
				}
			}
			c.propose()
		case termRequest:
			return errors.New("the server has ended the session")
		}
	default: // compression, IPv6: not here
		c.id++
		c.say(pppLCP, protoReject, c.id, append(binary.BigEndian.AppendUint16(nil, f.proto), f.body[:min(len(f.body), 64)]...))
	}
	return nil
}

func (c *call) in() {
	if !c.loggedIn {
		c.loggedIn = true
		c.propose()
	}
}

func (c *call) lcp(code, id byte, body []byte) error {
	switch code {
	case confRequest:
		var no, other []byte
		auth, login := 0, uint16(0)
		for _, o := range options(body) {
			switch {
			case o[0] == optMRU, o[0] == optACCM, o[0] == optMagic:
			case o[0] == optAuth && len(o) >= 4:
				login = binary.BigEndian.Uint16(o[2:])
				if login == pppCHAP && len(o) == 5 && (o[4] == chapMSv2 || o[4] == 5) {
					auth = int(o[4])
				} else if login != pppPAP {
					other = append(other, optAuth, 5, pppCHAP>>8, pppCHAP&0xff, chapMSv2)
				}
			default:
				no = append(no, o...)
			}
		}
		if no != nil {
			c.say(pppLCP, confReject, id, no)
			return nil
		}
		if other != nil {
			c.say(pppLCP, confNak, id, other)
			return nil
		}
		c.say(pppLCP, confAck, id, body)
		c.lcpIs, c.lcpAuth, c.login = true, auth, login
		c.linked()
	case confAck:
		c.lcpOurs = true
		c.linked()
	case confNak, confReject: // of what we have asked for, everything is there for good manners only
		c.id++
		c.say(pppLCP, confRequest, c.id, nil)
	case termRequest:
		c.say(pppLCP, termAck, id, nil)
		if c.login != 0 && !c.loggedIn {
			return refused("%s", wrongPassword)
		}
		return errors.New("the server has ended the session")
	case echoRequest:
		c.say(pppLCP, echoReply, id, append(bytes.Clone(c.magic), body[min(4, len(body)):]...))
	}
	return nil
}

// linked is called when both sides know how to talk: now it is time to say who we are.
func (c *call) linked() {
	if !c.lcpOurs || !c.lcpIs {
		return
	}
	switch {
	case c.login == 0:
		c.in()
	case c.login == pppPAP && !c.loggedIn:
		c.id++
		b := append([]byte{byte(len(c.x.c.Username))}, c.x.c.Username...)
		c.say(pppPAP, 1, c.id, append(append(b, byte(len(c.x.c.Password))), c.x.c.Password...))
	}
}
