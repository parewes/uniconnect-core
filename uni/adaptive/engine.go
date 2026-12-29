// Package adaptive gets connections of chosen services through boxes that block them by what they read in the first packet.
// It stands between this machine and the network, looks only at the beginning of connections and sends the beginning of
// those that belong to a chosen service in another way: see Strategy. The server gets the same bytes as without it.
// Everything else passes untouched.
//
// Which strategy a service needs differs from network to network. Picker finds it, with as few attempts as it can, and
// remembers it.
package adaptive

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

// Wire is the place where outgoing packets are caught.
type Wire interface {
	// Read waits for a packet. tag belongs to it and goes back with Pass or Replace, one of which must follow.
	Read(b []byte) (n int, tag any, err error)
	// Pass lets the packet go as it is. done: nothing more of this connection is of interest.
	Pass(b []byte, tag any, done bool) error
	// Replace drops the packet and sends these.
	Replace(out [][]byte, tag any) error
	Close() error
}

// The parts of a service that are blocked, and got through, separately.
const (
	Web   = "web"   // TCP: sites, API
	Quic  = "quic"  // sites over QUIC
	Voice = "voice" // calls
)

// Engine changes the packets of the services it has been told about.
type Engine struct {
	// Match finds the service of a connection nobody has announced with Track; "" if it is none of them.
	Match func(Flow) string

	mu       sync.Mutex
	services map[string]map[string]*Strategy
	flows    map[flowKey]*flow
	tracked  map[trackKey]track
	treated  map[string]int
	swept    time.Time
}

// Flow is what can be seen of a connection.
type Flow struct {
	Network  string // tcp | udp
	Host     string // from the ClientHello; for QUIC it may be empty
	Voice    bool
	From, To netip.AddrPort
}

type flowKey struct {
	proto    byte
	src, dst netip.AddrPort
}

type trackKey struct {
	proto byte
	port  uint16
}

// track is what the program itself knows about a connection it opens: which service it is for, whatever the name.
type track struct {
	service string
	test    *Strategy // instead of the strategy of the service
	testing bool
	unfit   func() // the strategy cannot be used on this connection
	at      time.Time
}

type flow struct {
	at    time.Time
	first packet   // the first packet of the beginning
	held  [][]byte // the packets that have not been sent yet
	data  []byte
	base  uint32
	how   *Strategy // how the beginning was sent
	hello hello
	times int
}

const (
	trackTime = 2 * time.Hour // Forget comes long before
	flowTime  = 30 * time.Second
	maxFlows  = 4096
	maxAgain  = 4 // so many times the beginning is sent anew when it gets lost
)

func NewEngine() *Engine {
	return &Engine{services: map[string]map[string]*Strategy{}, flows: map[flowKey]*flow{}, tracked: map[trackKey]track{}, treated: map[string]int{}}
}

// Set chooses the strategy for a part of a service; nil: packets pass untouched. Connections that are open already are
// not affected.
func (e *Engine) Set(service, part string, s *Strategy) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.services[service] == nil {
		e.services[service] = map[string]*Strategy{}
	}
	e.services[service][part] = s
}

// Strategy returns what is chosen.
func (e *Engine) Strategy(service, part string) *Strategy {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.services[service][part]
}

// Treated is how many connections of the service were changed.
func (e *Engine) Treated(service string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.treated[service]
}

// Track announces a connection by its local port, before anything is sent over it.
func (e *Engine) Track(network string, port uint16, service string) {
	e.track(network, port, track{service: service})
}

// test announces a connection that tries a strategy; nil: without any.
func (e *Engine) test(network string, port uint16, service string, s *Strategy, unfit func()) {
	e.track(network, port, track{service: service, test: s, testing: true, unfit: unfit})
}

// unfit tells a test that it is of no use to wait.
func (e *Engine) unfit(p *packet) {
	if t := e.tracked[trackKey{p.proto, p.src().Port()}]; t.unfit != nil {
		t.unfit()
	}
}

func (e *Engine) track(network string, port uint16, t track) {
	proto := byte(protoTCP)
	if network == "udp" {
		proto = protoUDP
	}
	t.at = time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.tracked[trackKey{proto, port}] = t
}

// Forget ends what Track has begun: the port may go to another connection.
func (e *Engine) Forget(network string, port uint16) {
	proto := byte(protoTCP)
	if network == "udp" {
		proto = protoUDP
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.tracked, trackKey{proto, port})
}

// Run works until the wire is closed.
func (e *Engine) Run(w Wire) error {
	b := make([]byte, 0xffff+40)
	lost := 0
	for {
		n, tag, err := w.Read(b)
		if err != nil {
			return err
		}
		out, pass, done := e.handle(b[:n])
		if pass {
			err = w.Pass(b[:n], tag, done)
		} else {
			err = w.Replace(out, tag)
		}
		if errors.Is(err, errClosed) {
			return err
		}
		if err == nil {
			lost = 0
			continue
		}
		// one packet is lost, as it happens to packets; but if none gets back on its way, it is we who cut the connections
		if lost++; lost >= maxLost {
			return fmt.Errorf("%w: %w", ErrLost, err)
		}
	}
}

// maxLost is how many packets in a row may fail to go on before the module is given up.
const maxLost = 30

// ErrLost: what is caught does not get back on its way.
var ErrLost = errors.New("adaptive: packets that are caught do not go on")

var errClosed = errors.New("adaptive: closed")

// handle decides about one packet: it passes, or out goes instead of it (nothing: it is dropped or waits for the next).
func (e *Engine) handle(b []byte) (out [][]byte, pass, done bool) {
	p, ok := parsePacket(b)
	if !ok {
		return nil, true, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	e.sweep(now)
	if p.proto == protoTCP {
		return e.tcp(&p, now)
	}
	return e.udp(&p, now)
}

func (e *Engine) sweep(now time.Time) {
	if now.Sub(e.swept) < flowTime/3 && len(e.flows) < maxFlows {
		return
	}
	e.swept = now
	for k, f := range e.flows {
		if now.Sub(f.at) > flowTime || len(e.flows) >= maxFlows {
			delete(e.flows, k)
		}
	}
	for k, t := range e.tracked {
		if now.Sub(t.at) > trackTime {
			delete(e.tracked, k)
		}
	}
}

// choose finds the service of a connection and how it is to be sent.
func (e *Engine) choose(p *packet, host, part string) (service string, s *Strategy) {
	if t, ok := e.tracked[trackKey{p.proto, p.src().Port()}]; ok {
		if t.testing {
			return t.service, t.test
		}
		service = t.service
	} else if e.Match != nil {
		network := "tcp"
		if p.proto == protoUDP {
			network = "udp"
		}
		service = e.Match(Flow{Network: network, Host: host, Voice: part == Voice, From: p.src(), To: p.dst()})
	}
	return service, e.services[service][part]
}

// needed says whether a strategy could apply at all, before the name is known.
func (e *Engine) needed(p *packet, part string) bool {
	if t, ok := e.tracked[trackKey{p.proto, p.src().Port()}]; ok {
		return t.testing && t.test != nil || !t.testing && e.services[t.service][part] != nil
	}
	for _, s := range e.services {
		if s[part] != nil {
			return true
		}
	}
	return false
}

func (e *Engine) tcp(p *packet, now time.Time) (out [][]byte, pass, done bool) {
	data := p.payload()
	if len(data) == 0 || p.flags()&(flagSYN|flagRST) != 0 {
		return nil, true, false
	}
	key := flowKey{protoTCP, p.src(), p.dst()}
	f := e.flows[key]
	if f == nil {
		h, ok := readHello(data)
		if !ok || !e.needed(p, Web) {
			return nil, true, true
		}
		first, _ := parsePacket(bytes.Clone(p.b))
		f = &flow{at: now, first: first, data: bytes.Clone(data), base: p.seq(), held: [][]byte{first.b}}
		e.flows[key] = f
		if h.incomplete {
			return nil, false, false // the rest is right behind
		}
		return e.send(key, f, h)
	}
	at := int(int32(p.seq() - f.base))
	switch {
	case f.held != nil && at == len(f.data): // the rest of the beginning
		f.data = append(f.data, data...)
		f.held = append(f.held, bytes.Clone(p.b))
		h, ok := readHello(f.data)
		if ok && h.incomplete {
			return nil, false, false
		}
		if !ok {
			return e.release(key, f)
		}
		return e.send(key, f, h)
	case f.held != nil: // it comes again or out of order: do not get in the way
		f.held = append(f.held, bytes.Clone(p.b))
		return e.release(key, f)
	case at >= 0 && at < len(f.data): // the beginning was lost: once more in the same way
		if f.times++; f.how == nil || f.times > maxAgain {
			return nil, true, false
		}
		if out = f.how.tcp(&f.first, f.data, &f.hello); out == nil {
			return nil, true, false
		}
		return out, false, false
	}
	delete(e.flows, key) // the server has got the beginning
	return nil, true, true
}

// send sends the beginning that is complete now.
func (e *Engine) send(key flowKey, f *flow, h hello) (out [][]byte, pass, done bool) {
	service, how := e.choose(&f.first, h.host, Web)
	if how == nil {
		return e.release(key, f)
	}
	if out = how.tcp(&f.first, f.data, &h); out == nil {
		e.unfit(&f.first)
		return e.release(key, f)
	}
	f.how, f.hello, f.held = how, h, nil
	e.treated[service]++
	return out, false, false
}

// release sends what was held back as it came.
func (e *Engine) release(key flowKey, f *flow) (out [][]byte, pass, done bool) {
	delete(e.flows, key)
	if len(f.held) == 1 {
		return nil, true, true
	}
	return f.held, false, false
}

func (e *Engine) udp(p *packet, now time.Time) (out [][]byte, pass, done bool) {
	h, ok := readDatagram(p.payload())
	if !ok {
		return nil, true, true
	}
	part := Quic
	if h.kind == kindVoice {
		part = Voice
	}
	if !e.needed(p, part) {
		return nil, true, true
	}
	service, how := e.choose(p, h.host, part)
	if how == nil {
		return nil, true, true
	}
	if how.Refuse {
		return nil, false, false
	}
	key := flowKey{protoUDP, p.src(), p.dst()}
	f := e.flows[key]
	if f == nil {
		f = &flow{at: now}
		e.flows[key] = f
		e.treated[service]++
	}
	if f.times++; f.times > maxAgain { // the hello may take a few packets, and they may get lost
		return nil, true, true
	}
	if out = how.udp(p); out == nil {
		e.unfit(p)
		return nil, true, true
	}
	return out, false, false
}
