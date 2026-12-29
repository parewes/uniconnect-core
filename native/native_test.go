package native

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// ---------- configs ----------

const testServers = `"servers": [
	{"id": "a", "protocol": "vless", "address": "192.0.2.1", "port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"},
	{"id": "b", "protocol": "hysteria2", "address": "192.0.2.2", "port": 443, "password": "p", "tls": {"sni": "b.example"}}]`

func TestParse(t *testing.T) {
	good := `{ // a comment
		"version": 3, "log": {"level": "warn"}, # another one
		"inbounds": [
			{"type": "tun", "tag": "tun", "interface_name": "uctun", "mtu": 1500, "address": ["172.31.250.1/30", "fdfe:5500::1/126"], "auto_route": false, "stack": "gvisor"},
			{"type": "direct", "tag": "dns", "listen": "127.0.0.1", "listen_port": 5335}],
		` + testServers + `,
		"groups": [{"id": "g", "type": "select", "members": ["a", "b"], "default": "b"}],
		"dns": {"profiles": [{"id": "x", "servers": ["https://1.1.1.1/dns-query"]}], "default": "x"},
		"services": [{"id": "openai", "route": "g"}],
		"rules": [{"name": "url in a string: http://x/*y*/", "domain": "bank.example", "route": "direct"}],
		"default": "a" /* the
		end */ }`
	if err := Check([]byte(good)); err != nil {
		t.Fatal(err)
	}
	with := func(more string) string { return `{"version": 3, ` + testServers + `, "default": "a"` + more + `}` }
	for config, want := range map[string]string{
		`{"version": 4, "default": "direct"}`:                                                                                                       "version 4",
		`{"version": 3}`:                                                                                                                            "default",
		`{"version": 3, "default": "nobody"}`:                                                                                                       "nobody",
		with(`, "nonsense": 1`):                                                                                                                     "nonsense",
		with(`, "experimental": {"clash_api": {"port": 1}}`):                                                                                        "port",
		with(`, "experimental": {"clash_api": {"external_controller": "9090"}}`):                                                                    "9090",
		with(`, "inbounds": [{"type": "mixed", "listen": "127.0.0.1"}]`):                                                                            "port",
		with(`, "inbounds": [{"type": "shadowsocks", "listen": "127.0.0.1"}]`):                                                                      "shadowsocks",
		with(`, "inbounds": [{"type": "tun", "interface_name": "x", "address": "10.0.0.1/30", "stack": "lwip"}]`):                                   "lwip",
		with(`, "inbounds": [{"type": "tun", "interface_name": "x", "address": "10.0.0.1/30", "mtu": 576}]`):                                        "mtu",
		with(`, "groups": [{"id": "g", "type": "select", "members": ["c"]}]`):                                                                       `"c"`,
		with(`, "groups": [{"id": "g", "type": "select", "members": ["a"], "default": "b"}]`):                                                       `"b"`,
		with(`, "groups": [{"id": "g", "type": "best", "members": ["a"]}]`):                                                                         "best",
		with(`, "groups": [{"id": "g", "type": "urltest", "members": ["h"]}, {"id": "h", "type": "urltest", "members": ["g"]}]`):                    "circle",
		with(`, "dns": {"default": "nothing"}`):                                                                                                     "nothing",
		with(`, "log": {"level": "loud"}`):                                                                                                          "loud",
		`{"version": 3, "servers": [{"id": "t", "outbound": {"type": "tor"}}], "default": "t"}`:                                                     "tor",
		`{"version": 3, "servers": [{"id": "t", "protocol": "vless", "address": "x", "port": 1, "uuid": "u", "extra": 1}], "default": "t"}`:         "extra",
		`{"version": 3, "servers": [{"id": "t", "protocol": "hysteria2", "address": "x", "port": 1, "password": "p", "via": "y"}], "default": "t"}`: `"y"`,
	} {
		if err := Check([]byte(config)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want something about %s", config, err, want)
		}
	}
}

// ---------- groups ----------

type fakeServer struct {
	broken atomic.Bool
	delay  time.Duration
	dialed atomic.Int32
}

func (f *fakeServer) DialTCP(ctx context.Context, _ uni.Target) (net.Conn, error) {
	f.dialed.Add(1)
	if f.broken.Load() {
		return nil, errors.New("broken")
	}
	a, b := net.Pipe()
	go func() { // answers everything like a web server
		buf := make([]byte, 4096)
		if _, err := b.Read(buf); err != nil {
			return
		}
		time.Sleep(f.delay)
		_, _ = b.Write([]byte("HTTP/1.1 204 No Content\r\n\r\n"))
		_ = b.Close()
	}()
	return a, nil
}
func (f *fakeServer) ListenUDP(context.Context, uni.Target) (uni.PacketConn, error) {
	return nil, uni.ErrNoUDP
}
func (f *fakeServer) Close() error { return nil }

func fakeGroup(kind string, servers ...*fakeServer) (*group, []*node) {
	g := &group{id: "g", kind: kind, link: "http://test.example/", interval: time.Hour, results: map[*node]result{}, log: newLogger(logOptions{Disabled: true})}
	for i, s := range servers {
		g.members = append(g.members, &node{id: fmt.Sprint("s", i), out: s})
	}
	g.chosen = g.members[0]
	return g, g.members
}

func through(t *testing.T, g *group, to string) *node {
	t.Helper()
	c, leaf, err := (&node{id: g.id, group: g}).dialTCP(t.Context(), uni.NewTarget(to, 443))
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	return leaf
}

func TestGroups(t *testing.T) {
	slow, fast, dead := &fakeServer{delay: 300 * time.Millisecond}, &fakeServer{delay: 10 * time.Millisecond}, &fakeServer{}
	dead.broken.Store(true)
	g, m := fakeGroup(kindFastest, dead, slow, fast)
	defer g.close()
	if leaf := through(t, g, "x.example"); leaf != m[1] { // nobody is measured yet: the next one after the broken one
		t.Fatalf("at the beginning: %s", leaf.id)
	}
	for end := time.Now().Add(5 * time.Second); through(t, g, "x.example") != m[2]; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the fastest is not used")
		}
	}
	fast.broken.Store(true)
	if leaf := through(t, g, "x.example"); leaf != m[1] {
		t.Fatalf("after a failure: %s", leaf.id)
	}

	one, two, three := &fakeServer{}, &fakeServer{}, &fakeServer{}
	g, m = fakeGroup(kindBalance, one, two, three)
	defer g.close()
	g.measureAll(t.Context())
	places := map[*node]int{}
	first := map[string]*node{}
	for i := range 200 {
		site := fmt.Sprintf("site%d.example", i)
		first[site] = through(t, g, site)
		places[first[site]]++
		if through(t, g, site) != first[site] {
			t.Fatal("a site has changed its server")
		}
	}
	for _, x := range m {
		if places[x] < 30 {
			t.Fatalf("%s has got %d sites of 200", x.id, places[x])
		}
	}
	two.broken.Store(true)
	for site, before := range first {
		if now := through(t, g, site); now == m[1] || before != m[1] && now != before {
			t.Fatalf("%s: %s, before %s", site, now.id, before.id)
		}
	}

	g, m = fakeGroup(kindTurns, one, three)
	defer g.close()
	g.measureAll(t.Context())
	if a, b, c := through(t, g, "x"), through(t, g, "x"), through(t, g, "x"); a == b || a != c {
		t.Fatal("they do not take turns")
	}

	g, m = fakeGroup(kindSelect, dead, fast)
	if _, _, err := (&node{group: g}).dialTCP(t.Context(), uni.NewTarget("x", 1)); err == nil {
		t.Fatal("the choice of the owner was changed")
	}
	if (&node{group: g}).carries(m[1]) || !(&node{group: g}).carries(m[0]) {
		t.Fatal("carries")
	}
}

// ---------- the whole way: a client stack, the tunnel, rules, a server ----------

// cable is a tunnel interface without a system: the other end is another stack.
type cable struct {
	toCore chan []byte
	other  *channel.Endpoint
	done   chan struct{}
	once   sync.Once
}

func (w *cable) read() ([]byte, error) {
	select {
	case p := <-w.toCore:
		return p, nil
	case <-w.done:
		return nil, os.ErrClosed
	}
}

func (w *cable) write(parts [][]byte, _ stack.GSO, _ int) error {
	b := slices.Concat(parts...)
	version := ipv4.ProtocolNumber
	if header.IPVersion(b) == header.IPv6Version {
		version = header.IPv6ProtocolNumber
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	w.other.InjectInbound(version, p)
	p.DecRef()
	return nil
}
func (w *cable) offload() bool { return false }
func (w *cable) Close() error  { w.once.Do(func() { close(w.done) }); return nil }

// client is a computer behind the router.
func client(t *testing.T) (*stack.Stack, *cable) {
	w := &cable{toCore: make(chan []byte, 512), other: channel.New(512, 1500, ""), done: make(chan struct{})}
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	if err := noRACK(s); err != nil {
		t.Fatal(err)
	}
	if e := s.CreateNIC(1, w.other); e != nil {
		t.Fatal(e)
	}
	a := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFrom4([4]byte{192, 168, 77, 50}).WithPrefix()}
	if e := s.AddProtocolAddress(1, a, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			p := w.other.ReadContext(ctx)
			if p == nil {
				return
			}
			b := slices.Concat(p.AsSlices()...)
			p.DecRef()
			select {
			case w.toCore <- b:
			case <-w.done:
				return
			}
		}
	}()
	t.Cleanup(func() { cancel(); s.Close() })
	return s, w
}

// mirror sends everything to servers on this machine, whatever the address is, and remembers who was asked for.
type mirror struct {
	uni.Direct
	tcp, udp netip.AddrPort
	mu       sync.Mutex
	seen     []uni.Target
	sockets  atomic.Int32
}

func (m *mirror) note(to uni.Target) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seen = append(m.seen, to)
}

func (m *mirror) asked() []uni.Target {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.seen)
}

func (m *mirror) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	m.note(to)
	return m.Direct.DialTCP(ctx, uni.Target{IP: m.tcp.Addr(), Port: m.tcp.Port()})
}

func (m *mirror) ListenUDP(ctx context.Context, to uni.Target) (uni.PacketConn, error) {
	m.note(to)
	m.sockets.Add(1)
	pc, err := m.Direct.ListenUDP(ctx, to)
	return &mirrorPacket{PacketConn: pc, to: uni.Target{IP: m.udp.Addr(), Port: m.udp.Port()}}, err
}
func (m *mirror) Close() error { return nil }

type mirrorPacket struct {
	uni.PacketConn
	to   uni.Target
	last atomic.Pointer[uni.Target]
}

func (p *mirrorPacket) WriteTo(b []byte, to uni.Target) (int, error) {
	p.last.Store(&to)
	return p.PacketConn.WriteTo(b, p.to)
}

func (p *mirrorPacket) ReadFrom(b []byte) (int, uni.Target, error) {
	n, _, err := p.PacketConn.ReadFrom(b)
	if last := p.last.Load(); last != nil {
		return n, *last, err
	}
	return n, uni.Target{}, err
}

func startTest(t *testing.T, config string) (*Core, *stack.Stack, *mirror, []byte) {
	t.Helper()
	body := make([]byte, 3<<20)
	_, _ = rand.Read(body)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() { // reads until the end, then sends the size of what has come and the body
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				n, _ := io.Copy(io.Discard, c)
				_, _ = fmt.Fprintf(c, "%d\n", n)
				_, _ = c.Write(body)
			}()
		}
	}()
	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		b := make([]byte, 64<<10)
		for {
			n, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(b[:n], from)
		}
	}()
	c, err := New(Options{Config: []byte(config), Memory: MemoryOptions{Keep: true}})
	if err != nil {
		t.Fatal(err)
	}
	m := &mirror{tcp: l.Addr().(*net.TCPAddr).AddrPort(), udp: echo.LocalAddr().(*net.UDPAddr).AddrPort()}
	c.direct.out = m
	s, w := client(t)
	if c.stack, err = newNetstack(w, 1500, c, "tun"); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	c.stack.start()
	t.Cleanup(func() { _ = c.Close() })
	return c, s, m, body
}

func full(ip string, port uint16) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(netip.MustParseAddr(ip).AsSlice()), Port: port}
}

func exchange(t *testing.T, s *stack.Stack, ip string, port uint16, first []byte, body []byte) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, s, full(ip, port), ipv4.ProtocolNumber)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Write(first); err != nil {
		return err
	}
	if err := conn.CloseWrite(); err != nil {
		return err
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		return err
	}
	if want := append(fmt.Appendf(nil, "%d\n", len(first)), body...); !bytes.Equal(got, want) {
		return fmt.Errorf("%d bytes of %d have come, or others", len(got), len(want))
	}
	return nil
}

func TestThroughTheTunnel(t *testing.T) {
	c, s, m, body := startTest(t, `{"version": 3, "log": {"level": "error"}, `+testServers+`,
		"rules": [{"domain": "blocked.example", "route": "block"}, {"domain": "secret.example", "route": "a"}, {"ip": "203.0.113.66", "route": "block"}], "default": "direct"}`)
	if err := exchange(t, s, "203.0.113.5", 80, []byte("GET / HTTP/1.1\r\nHost: site.example\r\n\r\n"), body); err != nil {
		t.Fatal(err)
	}
	upload := make([]byte, 2<<20)
	copy(upload, "POST ")
	if err := exchange(t, s, "203.0.113.5", 9999, upload, body); err != nil {
		t.Fatal("upload: ", err)
	}
	if seen := m.asked(); seen[0] != uni.NewTarget("203.0.113.5", 80) {
		t.Fatalf("it went to %s", seen[0])
	}
	before := len(m.asked())
	if err := exchange(t, s, "203.0.113.5", 80, []byte("GET / HTTP/1.1\r\nHost: www.blocked.example\r\n\r\n"), body); err == nil {
		t.Fatal("a blocked site has opened by its name")
	}
	if err := exchange(t, s, "203.0.113.66", 80, []byte("x"), body); err == nil {
		t.Fatal("a blocked address has opened")
	}
	if len(m.asked()) != before {
		t.Fatal("somebody was dialed for a blocked site")
	}

	// UDP: one socket of the program is one socket outside, whoever it talks to
	local := full("192.168.77.50", 40000)
	pc, err := gonet.DialUDP(s, &local, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	b := make([]byte, 64<<10)
	for i, size := range []int{10, 1200, 1472, 6000, 6000} { // the last ones go in fragments, and the first of them is longer than the buffer
		p := make([]byte, size)
		_, _ = rand.Read(p)
		p[0] = 0xff
		to := &net.UDPAddr{IP: net.IPv4(203, 0, 113, byte(10+i%2)), Port: 7777}
		if _, err := pc.WriteTo(p, to); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, from, err := pc.ReadFrom(b)
		if err != nil && i == 3 && runtime.GOOS == "windows" { // there it is lost, not cut off
			continue
		}
		if err != nil {
			t.Fatalf("udp %d: %v", size, err)
		}
		if i != 3 && !bytes.Equal(b[:n], p) || from.String() != to.String() {
			t.Fatalf("udp %d: %d bytes from %s", size, n, from)
		}
	}
	if n := m.sockets.Load(); n != 1 {
		t.Fatalf("%d sockets for one program", n)
	}

	// a change that is not about this connection does not break it, a change of its way does
	conn, err := gonet.DialContextTCP(t.Context(), s, full("203.0.113.7", 8080), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: long.example\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	wait := func(n int) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			c.connMu.Lock()
			open := c.streams
			c.connMu.Unlock()
			if open == n {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%d connections are open, not %d", open, n)
			}
		}
	}
	wait(1)
	config := func(rules string) []byte {
		return []byte(`{"version": 3, "log": {"level": "error"}, ` + testServers + `, "rules": [` + rules + `], "default": "direct"}`)
	}
	kept := c.state.Load().nodes["a"]
	if err := c.Reload(config(`{"domain": "other.example", "route": "a"}`)); err != nil {
		t.Fatal(err)
	}
	if c.state.Load().nodes["a"] != kept {
		t.Fatal("a server that has not changed was made anew")
	}
	time.Sleep(100 * time.Millisecond)
	wait(1)
	if err := c.Reload([]byte(`{"version": 3, "default": "nobody"}`)); err == nil {
		t.Fatal("a wrong config was taken")
	}
	wait(1)
	if err := c.Reload(config(`{"domain": "long.example", "route": "block"}`)); err != nil {
		t.Fatal(err)
	}
	wait(0)
	var restart *RestartError
	if err := c.Reload([]byte(`{"version": 3, "default": "direct", "inbounds": [{"type": "direct", "listen": "127.0.0.1", "listen_port": 5399}]}`)); !errors.As(err, &restart) {
		t.Fatalf("another inbound: %v", err)
	}
	if err := c.Reload([]byte(`{"version": 3, "default": "nobody", "inbounds": [{"type": "direct", "listen": "127.0.0.1", "listen_port": 5399}]}`)); err == nil || errors.As(err, &restart) {
		t.Fatalf("a wrong config with another inbound: %v", err)
	}
	if err := exchange(t, s, "203.0.113.5", 80, []byte("GET / HTTP/1.1\r\nHost: site.example\r\n\r\n"), body); err != nil {
		t.Fatal("after all of that: ", err)
	}
}

// A server without XUDP reaches one address with a connection: it must not get the packets for another one.
func TestOnePeer(t *testing.T) {
	for _, one := range []bool{false, true} {
		c, s, m, _ := startTest(t, `{"version": 3, "log": {"level": "error"}, "default": "direct"}`)
		c.direct.onePeer = one
		local := full("192.168.77.50", 40002)
		pc, err := gonet.DialUDP(s, &local, nil, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		for i := range 6 {
			to := &net.UDPAddr{IP: net.IPv4(203, 0, 113, byte(10+i%3)), Port: 7777}
			if _, err := pc.WriteTo([]byte("hello"), to); err != nil {
				t.Fatal(err)
			}
			_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, from, err := pc.ReadFrom(make([]byte, 100)); err != nil || from.String() != to.String() {
				t.Fatalf("%v, from %v, not %v", err, from, to)
			}
		}
		if want := map[bool]int32{false: 1, true: 3}[one]; m.sockets.Load() != want {
			t.Fatalf("one peer %v: %d sockets, want %d", one, m.sockets.Load(), want)
		}
	}
}

func TestRoom(t *testing.T) {
	if conns, flows := (MemoryOptions{LimitMiB: 30}).capacity(); conns != 352 || flows != 117 {
		t.Fatal(conns, flows)
	}
	c, s, _, body := startTest(t, `{"version": 3, "log": {"level": "error"}, "default": "direct"}`)
	c.connMu.Lock()
	c.mostConns = 2
	c.connMu.Unlock()
	var open []net.Conn
	for i := range 3 {
		conn, err := gonet.DialContextTCP(t.Context(), s, full("203.0.113.7", uint16(8000+i)), ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		open = append(open, conn)
		if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: x.example\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
		if i == 1 { // the first one is not the most silent any more
			_, _ = open[0].Write([]byte("more"))
			time.Sleep(50 * time.Millisecond)
		}
	}
	_ = open[1].SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := open[1].Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the most silent one is open: %v", err)
	}
	for _, i := range []int{0, 2} {
		_ = open[i].(interface{ CloseWrite() error }).CloseWrite()
		_ = open[i].SetReadDeadline(time.Now().Add(10 * time.Second))
		if got, err := io.ReadAll(open[i]); err != nil || len(got) < len(body) {
			t.Fatalf("connection %d: %d bytes, %v", i, len(got), err)
		}
	}
}

func TestDNS(t *testing.T) {
	c, s, _, _ := startTest(t, `{"version": 3, "log": {"level": "error"}, "dns": {"hosts": {"known.example": ["192.0.2.7", "2001:db8::7"]}},
		"rules": [{"domain": "ads.example", "route": "block"}], "default": "direct"}`)
	local := full("192.168.77.50", 40001)
	pc, err := gonet.DialUDP(s, &local, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ask := func(name string, typ uint16) *mdns.Msg {
		t.Helper()
		q := question(name, typ)
		b, _ := q.Pack()
		if _, err := pc.WriteTo(b, &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		b = make([]byte, 4096)
		n, from, err := pc.ReadFrom(b)
		if err != nil {
			t.Fatal(err)
		}
		r := &mdns.Msg{}
		if err := r.Unpack(b[:n]); err != nil || r.Id != q.Id || from.String() != "8.8.8.8:53" {
			t.Fatalf("%v, from %s", err, from)
		}
		return r
	}
	if r := ask("known.example", mdns.TypeA); len(addresses(r)) != 1 || addresses(r)[0].String() != "192.0.2.7" {
		t.Fatal(r)
	}
	if r := ask("Known.Example", mdns.TypeAAAA); len(addresses(r)) != 1 || addresses(r)[0].String() != "2001:db8::7" {
		t.Fatal(r)
	}
	if r := ask("x.ads.example", mdns.TypeA); r.Rcode != mdns.RcodeNameError {
		t.Fatal(r)
	}
	x, _ := c.Explain(route.Conn{Domain: "x.ads.example", Network: "tcp", Port: 443})
	if x.Route != route.Block || x.DNSProfile != route.Block {
		t.Fatalf("%+v", x)
	}
}
