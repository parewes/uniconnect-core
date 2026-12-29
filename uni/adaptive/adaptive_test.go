package adaptive

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/quicx"
)

const blocked = "media.blocked.example"

// client makes packets the way the system does.
type client struct {
	v6, stamps bool
	seq        uint32
}

func (c client) packets(data []byte, size int) (out [][]byte) {
	for at := 0; at < len(data); at += size {
		part := data[at:min(at+size, len(data))]
		tcp := make([]byte, 20)
		binary.BigEndian.PutUint16(tcp, 50000)
		binary.BigEndian.PutUint16(tcp[2:], 443)
		binary.BigEndian.PutUint32(tcp[4:], c.seq+uint32(at))
		binary.BigEndian.PutUint32(tcp[8:], 0x01020304)
		tcp[13], tcp[14] = 0x10, 0xff
		if at+size >= len(data) {
			tcp[13] |= flagPSH
		}
		if c.stamps {
			tcp = append(tcp, optionNop, optionNop, optionTimestamp, 10, 0x10, 0, 0, 1, 0, 0, 0, 2)
		}
		tcp[12] = byte(len(tcp)/4) << 4
		var ip []byte
		if c.v6 {
			ip = make([]byte, 40)
			ip[0], ip[6], ip[7] = 0x60, protoTCP, 64
			binary.BigEndian.PutUint16(ip[4:], uint16(len(tcp)+len(part)))
			copy(ip[8:], netip.MustParseAddr("2001:db8::1").AsSlice())
			copy(ip[24:], netip.MustParseAddr("2001:db8::2").AsSlice())
		} else {
			ip = make([]byte, 20)
			ip[0], ip[6], ip[8], ip[9] = 0x45, 0x40, 64, protoTCP
			binary.BigEndian.PutUint16(ip[2:], uint16(20+len(tcp)+len(part)))
			copy(ip[12:], []byte{192, 0, 2, 1, 198, 51, 100, 2})
		}
		b := slices.Concat(ip, tcp, part)
		p, _ := parsePacket(b)
		p.checksums()
		out = append(out, b)
	}
	return
}

// server takes packets by the rules of TCP: it is the judge of what a trick has done to the connection.
type server struct {
	first uint32
	next  uint32
	stamp uint32
	have  map[uint32]byte
	got   []byte
	bad   string
}

func newServer(first uint32) *server {
	return &server{first: first, next: first, stamp: 0x10000001, have: map[uint32]byte{}}
}

func (s *server) take(b []byte) {
	p, ok := parsePacket(b)
	if !ok || len(p.b) != len(b) {
		s.bad = "a broken packet"
		return
	}
	if p.l4sum() != 0xffff || !p.v6 && sum(b[:p.l4], 0) != 0xffff {
		s.bad = "a wrong checksum"
		return
	}
	drop := false
	p.options(func(kind byte, at, _ int) bool {
		if kind == optionMD5 {
			drop = true
		}
		if kind == optionTimestamp && int32(binary.BigEndian.Uint32(b[at+2:])-s.stamp) < 0 {
			drop = true
		}
		return true
	})
	from := p.seq()
	data := p.payload()
	if drop || int32(from+uint32(len(data))-s.next) <= 0 || int32(from-s.next) > 65535 || int32(binary.BigEndian.Uint32(b[p.l4+8:])-0x01020304) < 0 {
		return
	}
	for i, x := range data {
		at := from + uint32(i)
		if int32(at-s.next) < 0 { // had it already
			continue
		}
		if old, ok := s.have[at]; ok && old != x {
			s.bad = fmt.Sprintf("two different bytes at %d", at-s.first)
		}
		s.have[at] = x
	}
	for {
		x, ok := s.have[s.next]
		if !ok {
			return
		}
		s.got = append(s.got, x)
		s.next++
	}
}

// The boxes on the way. Each returns whether it has recognised the site.
var boxes = boxesFor(blocked)

func boxesFor(name string) map[string]func(out [][]byte) bool {
	return map[string]func(out [][]byte) bool{
		// looks for the name in every packet
		"packet": func(out [][]byte) bool {
			return slices.ContainsFunc(out, func(b []byte) bool { return bytes.Contains(b, []byte(name)) })
		},
		// believes the first ClientHello it sees
		"first": func(out [][]byte) bool {
			for _, b := range out {
				p, _ := parsePacket(b)
				if h, ok := readHello(p.payload()); ok && !h.incomplete {
					return h.host == name
				}
				if bytes.Contains(p.payload(), []byte(name)) {
					return true
				}
			}
			return false
		},
		// puts the stream together by the numbers, the first byte at a place wins; does not know what a server throws away
		"stream": func(out [][]byte) bool {
			var low uint32
			have := map[uint32]byte{}
			for i, b := range out {
				p, _ := parsePacket(b)
				if i == 0 || int32(p.seq()-low) < 0 {
					low = p.seq()
				}
				for j, x := range p.payload() {
					if _, ok := have[p.seq()+uint32(j)]; !ok {
						have[p.seq()+uint32(j)] = x
					}
				}
			}
			var s []byte
			for i := low; ; i++ {
				x, ok := have[i]
				if !ok {
					break
				}
				s = append(s, x)
			}
			h, ok := readHello(s)
			return ok && h.host == name
		},
	}
}

func chromeHello(t *testing.T, id utls.ClientHelloID, host string) []byte {
	t.Helper()
	u := utls.UClient(nil, &utls.Config{ServerName: host}, id)
	if err := u.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	raw := u.HandshakeState.Hello.Raw
	return append([]byte{0x16, 3, 1, byte(len(raw) >> 8), byte(len(raw))}, raw...)
}

const request = "GET /page HTTP/1.1\r\nUser-Agent: x\r\nHost: " + blocked + ":80\r\nAccept: */*\r\n\r\n"

// Whatever a strategy does, the server gets exactly the bytes of the program; and at least one kind of box is blind.
func TestStrategies(t *testing.T) {
	hellos := map[string][]byte{"small": chromeHello(t, utls.HelloChrome_120, blocked), "big": chromeHello(t, utls.HelloChrome_Auto, blocked), "http": []byte(request)}
	if len(hellos["big"]) < 1500 {
		t.Fatalf("the big ClientHello has only %d bytes", len(hellos["big"]))
	}
	for i := range tcpStrategies {
		s := &tcpStrategies[i]
		blind := map[string]bool{}
		used := 0
		for name, data := range hellos {
			for _, v6 := range []bool{false, true} {
				for _, stamps := range []bool{false, true} {
					c := client{v6: v6, stamps: stamps, seq: 0xffffff00} // the numbers go over zero
					original := c.packets(data, 1400)
					first, ok := parsePacket(original[0])
					if !ok {
						t.Fatal("not a packet")
					}
					h, ok := readHello(data)
					if !ok || h.host != blocked || h.incomplete {
						t.Fatalf("%s: %+v", name, h)
					}
					out := s.tcp(&first, data, &h)
					if out == nil {
						if s.fits(&first) {
							t.Errorf("%s, %s: nothing to send", s.ID, name)
						}
						continue
					}
					used++
					sv := newServer(c.seq)
					for _, b := range out {
						if len(b) > 1500 {
							t.Errorf("%s, %s: a packet of %d bytes", s.ID, name, len(b))
						}
						sv.take(b)
					}
					if sv.bad != "" || !bytes.Equal(sv.got, data) {
						t.Errorf("%s, %s, v6 %v, timestamps %v: the server has got %d bytes of %d %s", s.ID, name, v6, stamps, len(sv.got), len(data), sv.bad)
					}
					for box, sees := range boxes {
						if !sees(out) {
							blind[box] = true
						}
					}
				}
			}
		}
		if used == 0 || len(blind) == 0 {
			t.Errorf("%s: used %d times, blinds %v", s.ID, used, blind)
		}
		t.Logf("%-14s used %2d of 12, blinds %v", s.ID, used, blind)
	}
	for box, sees := range boxes {
		if first := (client{seq: 1}).packets(hellos["small"], 1400); !sees(first) {
			t.Errorf("the box %q does not see even an ordinary hello: the test proves nothing", box)
		}
	}
}

// Without timestamps a fake "from the past" would reach the program on the other side: such a strategy must not be used.
func TestUnsafeFakes(t *testing.T) {
	data := chromeHello(t, utls.HelloChrome_120, blocked)
	first, _ := parsePacket(client{seq: 5}.packets(data, 1400)[0])
	h, _ := readHello(data)
	for i := range tcpStrategies {
		s := &tcpStrategies[i]
		risky := s.Cut != nil && (s.Cut.Kind == cutHost || s.Cut.Kind == cutFaked) && s.Cut.Fool.Seq == 0
		for _, f := range s.Fakes {
			risky = risky || f.Fool.Seq == 0
		}
		if out := s.tcp(&first, data, &h); risky != (out == nil) {
			t.Errorf("%s: risky %v, but %d packets", s.ID, risky, len(out))
		}
	}
}

func TestHello(t *testing.T) {
	big := chromeHello(t, utls.HelloChrome_Auto, "WWW.Example.COM")
	if h, ok := readHello(big); !ok || h.host != "www.example.com" || string(big[h.from:h.to]) != "WWW.Example.COM" && string(big[h.from:h.to]) != "www.example.com" || len(h.session) != 32 {
		t.Errorf("%+v", h)
	}
	for _, n := range []int{3, 5, 100, len(big) - 1} {
		if h, ok := readHello(big[:n]); !ok || !h.incomplete {
			t.Errorf("%d bytes of %d: %+v %v", n, len(big), h, ok)
		}
	}
	h, ok := readHello([]byte(request))
	if !ok || h.host != blocked || request[h.from:h.to] != blocked {
		t.Errorf("%+v", h)
	}
	for _, s := range []string{"", "SSH-2.0-x\r\n", "\x16\x03\x01\x00\x02\x02\x00", "\x17\x03\x03\x00\x01x", "GETTING"} {
		if h, ok := readHello([]byte(s)); ok {
			t.Errorf("%q: %+v", s, h)
		}
	}
	for i := range big { // cut anywhere and damaged: no panic
		_, _ = readHello(big[i:])
		b := bytes.Clone(big)
		b[i] ^= 0xff
		_, _ = readHello(b)
	}
	at := func(s string) string {
		i, ok := h.place(s, len(request))
		if !ok {
			return "none"
		}
		return request[i:min(i+3, len(request))]
	}
	for s, want := range map[string]string{"host": "med", "endhost": ":80", "sld": "blo", "sld+2": "ock", "midsld": "cke", "endsld": ".ex", "endhost-1": "e:8", "1": "ET ", "-2": "\r\n", "0": "none", "9999": "none", "x": "none", "sld+x": "none"} {
		if got := at(s); got != want {
			t.Errorf("%s: %q, expected %q", s, got, want)
		}
	}
}

func TestFalseName(t *testing.T) {
	for n := 1; n < 40; n++ {
		if b := falseName(decoyHost, n); len(b) != n || strings.HasPrefix(string(b), ".") {
			t.Errorf("%d: %q", n, b)
		}
	}
	if s := string(falseName(decoyHost, 21)); !strings.HasSuffix(s, "."+decoyHost) {
		t.Errorf("%q", s)
	}
}

// catcher keeps the datagrams of a QUIC client.
type catcher struct {
	mu   sync.Mutex
	sent [][]byte
	stop chan struct{}
}

func (c *catcher) WriteTo(b []byte, _ uni.Target) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, bytes.Clone(b))
	return len(b), nil
}
func (c *catcher) ReadFrom([]byte) (int, uni.Target, error) {
	<-c.stop
	return 0, uni.Target{}, net.ErrClosed
}
func (c *catcher) SetReadDeadline(time.Time) error { return nil }
func (c *catcher) Close() error {
	defer func() { _ = recover() }()
	close(c.stop)
	return nil
}

func quicPackets(t *testing.T, host string, chrome bool) [][]byte {
	t.Helper()
	c := &catcher{stop: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, _ = quicx.Dial(ctx, c, uni.NewTarget("198.51.100.2", 443), &tls.Config{ServerName: host, NextProtos: []string{"h3"}}, quicx.Options{Chrome: chrome})
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.sent) == 0 {
		t.Fatal("no packets")
	}
	return c.sent
}

func udpPacket(data []byte) []byte {
	b := make([]byte, 28, 28+len(data))
	b[0], b[8], b[9] = 0x45, 64, protoUDP
	binary.BigEndian.PutUint16(b[2:], uint16(28+len(data)))
	copy(b[12:], []byte{192, 0, 2, 1, 198, 51, 100, 2})
	binary.BigEndian.PutUint16(b[20:], 50001)
	binary.BigEndian.PutUint16(b[22:], 443)
	binary.BigEndian.PutUint16(b[24:], uint16(8+len(data)))
	b = append(b, data...)
	p, _ := parsePacket(b)
	p.checksums()
	return b
}

func TestQUIC(t *testing.T) {
	fake, err := fakeQUIC(decoyHost)
	if err != nil {
		t.Fatal(err)
	}
	if h, ok := readDatagram(fake); !ok || h.kind != kindQUIC || h.host != decoyHost || len(fake) != 1200 {
		t.Errorf("the fake: %+v, %d bytes", h, len(fake))
	}
	for _, chrome := range []bool{false, true} {
		names := ""
		for _, b := range quicPackets(t, blocked, chrome) {
			h, ok := readDatagram(b)
			if !ok || h.kind != kindQUIC {
				t.Errorf("chrome %v: %d bytes are not recognised", chrome, len(b))
			}
			names += h.host
		}
		t.Logf("chrome %v: the name in the packets: %q", chrome, names) // the big hello of Chrome is spread over two
	}
	real := quicPackets(t, blocked, true)[0]
	for i := range quicStrategies {
		s := &quicStrategies[i]
		p, _ := parsePacket(udpPacket(real))
		out := s.udp(&p)
		if s.Refuse {
			if out == nil || len(out) != 0 {
				t.Errorf("%s: %d packets", s.ID, len(out))
			}
			continue
		}
		last, ok := parsePacket(out[len(out)-1])
		if !ok || !bytes.HasPrefix(last.payload(), real) || last.l4sum() != 0xffff {
			t.Errorf("%s: the real packet is not the last or is damaged", s.ID)
		}
		first, _ := parsePacket(out[0])
		if h, ok := readDatagram(first.payload()); !ok || h.host != decoyHost {
			t.Errorf("%s: the first packet is not the fake: %+v", s.ID, h)
		}
	}
	stun := []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	discord := append([]byte{0, 1, 0, 70}, make([]byte, 70)...)
	for _, b := range [][]byte{stun, discord} {
		if h, ok := readDatagram(b); !ok || h.kind != kindVoice {
			t.Errorf("%v: %+v", b, h)
		}
	}
	for _, b := range [][]byte{nil, {1}, stun[:19], make([]byte, 1200)} {
		if h, ok := readDatagram(b); ok {
			t.Errorf("%d bytes: %+v", len(b), h)
		}
	}
	for i := range real {
		b := bytes.Clone(real)
		b[i] ^= 0xff
		_, _ = readDatagram(b)
		_, _ = readDatagram(real[i:])
	}
}

// ---------- the engine ----------

func engine(strategy string) *Engine {
	e := NewEngine()
	e.Match = func(f Flow) string {
		if f.Network == "tcp" && strings.HasSuffix(f.Host, "blocked.example") {
			return "svc"
		}
		return ""
	}
	e.Set("svc", Web, find(tcpStrategies, strategy))
	return e
}

func deliver(e *Engine, packets [][]byte) (sent [][]byte) {
	for _, b := range packets {
		out, pass, _ := e.handle(bytes.Clone(b))
		if pass {
			sent = append(sent, b)
		} else {
			sent = append(sent, out...)
		}
	}
	return
}

func TestEngine(t *testing.T) {
	c := client{seq: 1000, stamps: true}
	big := chromeHello(t, utls.HelloChrome_Auto, blocked)
	check := func(what string, sent [][]byte, want []byte) {
		t.Helper()
		s := newServer(c.seq)
		for _, b := range sent {
			s.take(b)
		}
		if s.bad != "" || !bytes.Equal(s.got, want) {
			t.Errorf("%s: the server has got %d of %d bytes %s", what, len(s.got), len(want), s.bad)
		}
	}
	t.Run("a hello in two packets", func(t *testing.T) {
		e := engine("overlap-many")
		in := c.packets(big, 1400)
		if len(in) != 2 {
			t.Fatalf("%d packets", len(in))
		}
		if sent := deliver(e, in[:1]); len(sent) != 0 {
			t.Error("half of the hello is on its way already")
		}
		sent := deliver(e, in[1:])
		check("together", sent, big)
		if boxes["packet"](sent) || e.Treated("svc") != 1 {
			t.Errorf("the name is to be seen; treated %d", e.Treated("svc"))
		}
		again := deliver(e, in) // lost on the way: the system sends it once more
		check("again", again, big)
		if boxes["packet"](again) {
			t.Error("the name is to be seen the second time")
		}
		more := client{seq: c.seq + uint32(len(big)), stamps: true}.packets([]byte("the rest"), 1400)
		if out, pass, done := e.handle(more[0]); !pass || !done || out != nil {
			t.Error("what comes after the hello has to pass")
		}
	})
	t.Run("the second half never comes", func(t *testing.T) {
		e := engine("overlap")
		in := c.packets(big, 1400)
		_ = deliver(e, in[:1])
		sent := deliver(e, in[:1]) // the system repeats the first
		if len(sent) != 2 || !bytes.Equal(sent[0], in[0]) {
			t.Errorf("%d packets, both have to go as they are", len(sent))
		}
		check("then the rest", append(sent, deliver(e, in[1:])...), big)
	})
	t.Run("another site", func(t *testing.T) {
		e := engine("overlap")
		for _, id := range []utls.ClientHelloID{utls.HelloChrome_120, utls.HelloChrome_Auto} {
			hello := chromeHello(t, id, "other.example")
			in := c.packets(hello, 1400)
			sent := deliver(e, in)
			if len(sent) != len(in) || !bytes.Equal(slices.Concat(sent...), slices.Concat(in...)) {
				t.Error("packets of another site were changed")
			}
		}
		for _, data := range []string{"SSH-2.0-x\r\n", "\x17\x03\x03\x00\x01x", "GET / HTTP/1.1\r\nHost: other.example\r\n\r\n"} {
			in := c.packets([]byte(data), 1400)
			if out, pass, done := e.handle(in[0]); !pass || !done || out != nil {
				t.Errorf("%q was changed", data)
			}
		}
		if e.Treated("svc") != 0 {
			t.Errorf("treated %d", e.Treated("svc"))
		}
	})
	t.Run("announced", func(t *testing.T) {
		e := engine("split")
		hello := chromeHello(t, utls.HelloChrome_120, "unknown.example")
		in := c.packets(hello, 1400)
		e.Track("tcp", 50000, "svc") // the program knows better: the name says nothing
		if sent := deliver(e, in); len(sent) < 2 {
			t.Error("a connection of the service was not changed")
		}
		e = engine("split")
		e.Track("tcp", 50000, "another")
		if sent := deliver(e, c.packets(chromeHello(t, utls.HelloChrome_120, blocked), 1400)); len(sent) != 1 {
			t.Error("a connection of another service was changed")
		}
	})
	t.Run("a test", func(t *testing.T) {
		e := engine("split")
		in := c.packets(chromeHello(t, utls.HelloChrome_120, blocked), 1400)
		e.test("tcp", 50000, "svc", nil, nil)
		if sent := deliver(e, in); len(sent) != 1 {
			t.Error("a test without tricks was changed")
		}
		e.Forget("tcp", 50000)
		unfit := false
		e.test("tcp", 50000, "svc", find(tcpStrategies, "host-past"), func() { unfit = true })
		plain := client{seq: 1000}
		if sent := deliver(e, plain.packets(chromeHello(t, utls.HelloChrome_120, blocked), 1400)); len(sent) != 1 || !unfit {
			t.Errorf("%d packets, unfit %v: there are no timestamps", len(sent), unfit)
		}
	})
	t.Run("garbage", func(t *testing.T) {
		e := engine("overlap")
		in := c.packets(big, 1400)[0]
		for i := range in {
			_, _, _ = e.handle(bytes.Clone(in[:i]))
			b := bytes.Clone(in)
			b[i] ^= 0xff
			_, _, _ = e.handle(b)
		}
	})
	t.Run("quic", func(t *testing.T) {
		e := engine("overlap")
		e.Set("svc", Quic, find(quicStrategies, "quic-fake"))
		b := udpPacket(quicPackets(t, blocked, false)[0])
		e.Track("udp", 50001, "svc")
		if sent := deliver(e, [][]byte{b}); len(sent) != 7 || !bytes.Equal(sent[6][28:], b[28:]) {
			t.Errorf("%d packets", len(sent))
		}
		e.Set("svc", Quic, find(quicStrategies, "quic-off"))
		if sent := deliver(e, [][]byte{b}); len(sent) != 0 {
			t.Errorf("%d packets although QUIC is off", len(sent))
		}
		e.Forget("udp", 50001)
		e.Set("svc", Quic, nil)
		if sent := deliver(e, [][]byte{b}); len(sent) != 1 {
			t.Errorf("%d packets", len(sent))
		}
	})
}

// ---------- the search ----------

// world opens links by the strategy that is on trial.
type world struct {
	mu       sync.Mutex
	network  string
	opens    func(network, part, link, strategy string) bool
	unfit    map[string]bool
	offline  bool
	attempts []string
	port     uint16
	e        *Engine
}

func (w *world) try(ctx context.Context, part, link string, test func(string, uint16)) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.port++
	network := map[string]string{Web: "tcp", Quic: "udp"}[part]
	test(network, w.port)
	proto := map[string]byte{"tcp": protoTCP, "udp": protoUDP}[network]
	w.e.mu.Lock() // the other link of the same attempt may just be ending
	t := w.e.tracked[trackKey{proto, w.port}]
	w.e.mu.Unlock()
	id := ""
	if t.test != nil {
		id = t.test.ID
	}
	w.attempts = append(w.attempts, part+" "+id)
	if w.unfit[id] {
		t.unfit()
		return ctx.Err()
	}
	if w.offline || !w.opens(w.network, part, link, id) {
		return errors.New("blocked")
	}
	return nil
}

func search(t *testing.T, w *world, path string, services ...Service) *Picker {
	return searchOwn(t, w, path, -1, services...)
}

// searchOwn lets the picker make so many strategies.
func searchOwn(t *testing.T, w *world, path string, own int, services ...Service) *Picker {
	t.Helper()
	w.e = NewEngine()
	if w.network == "" {
		w.network = "home"
	}
	p := NewPicker(w.e, Env{Try: w.try, Network: func() string { return w.network }, Control: []string{"https://control.example"}, Log: func(s string) { t.Log(s) }},
		OpenStore(path), services, Limits{Rest: []time.Duration{time.Hour}, Own: own})
	t.Cleanup(p.Close)
	return p
}

func pick(t *testing.T, p *Picker, id string) map[string]Result {
	t.Helper()
	s, err := p.Pick(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return s.Parts
}

var svc = Service{ID: "svc", Probes: []string{"https://a.example", "https://b.example"}}

func TestPicker(t *testing.T) {
	control := "https://control.example"
	t.Run("not blocked", func(t *testing.T) {
		w := &world{opens: func(_, _, _, _ string) bool { return true }}
		p := search(t, w, "", svc)
		if r := pick(t, p, "svc")[Web]; r.State != StateFree || r.Attempts != 1 || w.e.Strategy("svc", Web) != nil {
			t.Errorf("%+v", r)
		}
	})
	t.Run("the first that opens everything", func(t *testing.T) {
		w := &world{opens: func(_, _, link, s string) bool {
			return link == control || s == "fake-past" || s == "host-old" || s == "fake-old" && link == "https://a.example"
		}}
		path := filepath.Join(t.TempDir(), "sub", "adaptive.json")
		p := search(t, w, path, svc)
		r := pick(t, p, "svc")[Web]
		if r.State != StateFound || r.Strategy != "fake-past" || r.Open != 2 || w.e.Strategy("svc", Web).ID != "fake-past" {
			t.Errorf("%+v", r)
		}
		if slices.Contains(w.attempts, "web host-old") {
			t.Error("the search went on after everything had opened")
		}
		// the next time in this network: one check
		w2 := &world{opens: w.opens}
		p2 := search(t, w2, path, svc)
		if r := pick(t, p2, "svc")[Web]; !r.Known || r.Attempts != 1 || r.Strategy != "fake-past" {
			t.Errorf("remembered: %+v", r)
		}
		// another network: what has helped goes first
		w3 := &world{opens: w.opens, network: "work"}
		p3 := search(t, w3, path, svc)
		if r := pick(t, p3, "svc")[Web]; r.Known || r.Attempts != 3 || r.Strategy != "fake-past" { // without, with, once more
			t.Errorf("another network: %+v", r)
		}
	})
	t.Run("what does not suit", func(t *testing.T) {
		w := &world{unfit: map[string]bool{"host-past": true, "fake-past": true}, opens: func(_, _, link, s string) bool { return link == control || s == "faked-old" }}
		r := pick(t, search(t, w, "", svc), "svc")[Web]
		if r.State != StateFound || r.Strategy != "faked-old" || !slices.Equal(r.Skipped, []string{"host-past", "fake-past"}) {
			t.Errorf("%+v", r)
		}
	})
	t.Run("the best there is", func(t *testing.T) {
		w := &world{opens: func(_, _, link, s string) bool {
			return link == control || s == "disorder" && link == "https://b.example"
		}}
		p := search(t, w, "", svc)
		if r := pick(t, p, "svc")[Web]; r.State != StatePartial || r.Strategy != "disorder" || r.Open != 1 {
			t.Errorf("%+v", r)
		}
	})
	t.Run("nothing helps", func(t *testing.T) {
		w := &world{opens: func(_, _, link, _ string) bool { return link == control }}
		p := search(t, w, "", svc)
		if r := pick(t, p, "svc")[Web]; r.State != StateNothing || w.e.Strategy("svc", Web) != nil || r.Error == "" {
			t.Errorf("%+v", r)
		}
		n := len(w.attempts)
		for range 10 { // the pause after a search in vain
			p.Report("svc", false)
		}
		time.Sleep(50 * time.Millisecond)
		w.mu.Lock()
		defer w.mu.Unlock()
		if len(w.attempts) != n {
			t.Error("the search has started again at once")
		}
	})
	t.Run("offline", func(t *testing.T) {
		w := &world{offline: true}
		path := filepath.Join(t.TempDir(), "adaptive.json")
		if r := pick(t, search(t, w, path, svc), "svc")[Web]; r.State != StateOffline || r.Attempts != 1 {
			t.Errorf("%+v", r)
		}
		if _, known := OpenStore(path).get("home", "svc", Web); known {
			t.Error("remembered something although there is no internet")
		}
	})
	t.Run("quic and voice", func(t *testing.T) {
		w := &world{opens: func(_, part, link, s string) bool { return link == control || part == Web }}
		s := svc
		s.Quic, s.Voice = true, true
		p := search(t, w, "", s)
		parts := pick(t, p, "svc")
		if parts[Web].State != StateFree || parts[Quic].Strategy != "quic-off" || parts[Voice].State != StateSet {
			t.Errorf("%+v", parts)
		}
	})
	t.Run("trouble", func(t *testing.T) {
		var mu sync.Mutex
		works := "overlap"
		w := &world{opens: func(_, _, link, s string) bool {
			mu.Lock()
			defer mu.Unlock()
			return link == control || s == works
		}}
		p := search(t, w, "", svc)
		pick(t, p, "svc")
		mu.Lock()
		works = "disorder"
		mu.Unlock()
		p.Report("svc", false)
		p.Report("svc", true) // one failure is nothing
		p.Report("svc", false)
		p.Report("svc", false)
		if p.status(p.services["svc"]).Searching {
			t.Error("too early")
		}
		p.Report("svc", false)
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if s := w.e.Strategy("svc", Web); s != nil && s.ID == "disorder" {
				break
			}
			if time.Now().After(end) {
				t.Fatal("no other way was found")
			}
		}
	})
	t.Run("another network", func(t *testing.T) {
		w := &world{opens: func(network, _, link, s string) bool {
			return link == control || network == "home" && s == "overlap" || network == "work" && s == ""
		}}
		p := search(t, w, "", svc)
		wait := func(network, want string) {
			t.Helper()
			for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				st := p.Status()[0]
				if !st.Searching && st.Network == network && st.Parts[Web].Strategy == want {
					return
				}
				if time.Now().After(end) {
					t.Fatalf("%+v", st)
				}
			}
		}
		p.Enter()
		wait("home", "overlap")
		w.mu.Lock()
		w.network = "work"
		w.mu.Unlock()
		p.Enter()
		wait("work", "")
		w.mu.Lock()
		w.network = "home"
		w.mu.Unlock()
		p.Enter()
		if s := w.e.Strategy("svc", Web); s == nil || s.ID != "overlap" {
			t.Error("what is remembered for the network has to be there at once")
		}
		wait("home", "overlap")
	})
}

// A box that lets a connection begin and stops it after some kilobytes; and what else a check must not take for success.
func TestProber(t *testing.T) {
	page := bytes.Repeat([]byte("x"), 100<<10)
	stop := make(chan struct{})
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/frozen" {
			w.Header().Set("Content-Length", strconv.Itoa(len(page)))
			_, _ = w.Write(page[:16<<10])
			w.(http.Flusher).Flush()
			<-stop
			return
		}
		if r.URL.Path == "/error" {
			w.WriteHeader(http.StatusForbidden) // the site itself has answered: it is not blocked
		}
		_, _ = w.Write(page)
	}))
	defer s.Close()
	defer close(stop)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	p := &Prober{Direct: &uni.Direct{}, RootCAs: roots, Lookup: func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}}
	port := s.Listener.Addr().(*net.TCPAddr).Port
	try := func(p *Prober, path string) error {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		var announced uint16
		err := p.Try(ctx, Web, fmt.Sprintf("https://example.com:%d%s", port, path), func(_ string, port uint16) { announced = port })
		if announced == 0 {
			t.Errorf("%s: the connection was not announced", path)
		}
		return err
	}
	for _, path := range []string{"/", "/error"} {
		if err := try(p, path); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	if err := try(p, "/frozen"); err == nil || !strings.Contains(err.Error(), "stops after") {
		t.Errorf("a frozen page: %v", err)
	}
	strange := *p
	strange.RootCAs = x509.NewCertPool() // a page of the provider instead of the site
	if err := try(&strange, "/"); err == nil {
		t.Error("a wrong certificate is not a success")
	}
}

// A game has no links to check: it is left alone while it works, gets what has helped others when its connections fail, and then the
// next one.
func TestBlind(t *testing.T) {
	w := &world{opens: func(_, _, _, s string) bool { return s == "overlap" }}
	path := filepath.Join(t.TempDir(), "a.json")
	game := Service{ID: "game"}
	p := search(t, w, path, game)
	p.store.win("overlap")
	now := func() string {
		if how := w.e.Strategy("game", Web); how != nil {
			return how.ID
		}
		return ""
	}
	p.Enter()
	for end := time.Now().Add(5 * time.Second); p.Status()[0].Parts[Web].State != StateReady; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%+v", p.Status())
		}
	}
	if now() != "" {
		t.Fatalf("%s although nothing fails", now())
	}
	for _, want := range []string{"overlap", "fake-old"} {
		before := now()
		for range defaults.Failures {
			p.Report("game", false)
		}
		for end := time.Now().Add(5 * time.Second); now() == before; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%q stays although nothing opens", before)
			}
		}
		if now() != want {
			t.Errorf("%s, not %s", now(), want)
		}
		for end := time.Now().Add(5 * time.Second); p.Status()[0].Searching && time.Now().Before(end); time.Sleep(time.Millisecond) {
		}
	}
	// after a restart it is left alone again, and what was the last goes first
	p.Enter()
	for end := time.Now().Add(5 * time.Second); p.Status()[0].Parts[Web].State != StateReady && time.Now().Before(end); time.Sleep(time.Millisecond) {
	}
	for end := time.Now().Add(5 * time.Second); p.Status()[0].Searching && time.Now().Before(end); time.Sleep(time.Millisecond) {
	}
	if now() != "" {
		t.Errorf("%s is set at once", now())
	}
	if r := pick(t, p, "game")[Web]; r.State != StateSet || r.Strategy != "fake-old" || !r.Known {
		t.Errorf("%+v", r)
	}
}

// brokenWire takes nothing back.
type brokenWire struct {
	fail func(n int) bool
	n    int
}

func (w *brokenWire) Read(b []byte) (int, any, error) {
	if w.n++; w.n > 1000 {
		return 0, nil, errClosed
	}
	return copy(b, make([]byte, 40)), nil, nil
}
func (w *brokenWire) Pass([]byte, any, bool) error {
	if w.fail(w.n) {
		return errors.New("the driver does not take it")
	}
	return nil
}
func (w *brokenWire) Replace([][]byte, any) error { return nil }
func (w *brokenWire) Close() error                { return nil }

func TestLostPackets(t *testing.T) {
	w := &brokenWire{fail: func(int) bool { return true }}
	if err := NewEngine().Run(w); !errors.Is(err, ErrLost) || w.n != maxLost {
		t.Errorf("%v after %d packets", err, w.n)
	}
	w = &brokenWire{fail: func(n int) bool { return n%maxLost != 0 }} // some get through: this is only a bad network
	if err := NewEngine().Run(w); !errors.Is(err, errClosed) || w.n != 1001 {
		t.Errorf("%v after %d packets", err, w.n)
	}
}
