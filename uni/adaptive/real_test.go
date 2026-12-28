//go:build linux || windows

package adaptive

// Real packets through a real system, with a box on the way that blocks a site by its name. Only on a machine made for
// tests, with the rights of an administrator and UNICONNECT_WIRE=1: a network of its own is made in Linux, a driver is
// loaded in Windows.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"

	"github.com/parewes/uniconnect-core/v2/uni"
)

const free = "free.example"

// place is the network of a test.
type place struct {
	four, six netip.Addr // of the site; six may be missing
	tcp, quic uint16
	// inside runs f where the site is.
	inside func(f func() error) error
	wire   WireOptions
	// box catches what goes to the site; it lies behind our wire.
	box func() (Wire, error)
}

// box is the censor: after every packet of a connection it looks at all of them once more, and once it has recognised the
// site, nothing of the connection passes.
type box struct {
	w    Wire
	sees atomic.Pointer[func([][]byte) bool]
	mu   sync.Mutex
	seen map[flowKey]*seen
}

type seen struct {
	packets [][]byte
	blocked bool
}

func (b *box) set(sees func([][]byte) bool) {
	b.mu.Lock()
	b.seen = map[flowKey]*seen{}
	b.mu.Unlock()
	b.sees.Store(&sees)
}

func (b *box) run() {
	buf := make([]byte, 0xffff+40)
	for {
		n, tag, err := b.w.Read(buf)
		if err != nil {
			return
		}
		if b.stops(buf[:n]) {
			_ = b.w.Replace(nil, tag)
		} else {
			_ = b.w.Pass(buf[:n], tag, false)
		}
	}
}

func (b *box) stops(raw []byte) bool {
	p, ok := parsePacket(raw)
	sees := *b.sees.Load()
	if !ok || sees == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	key := flowKey{p.proto, p.src(), p.dst()}
	f := b.seen[key]
	if f == nil {
		f = &seen{}
		b.seen[key] = f
	}
	if !f.blocked && len(p.payload()) > 0 && len(f.packets) < 100 {
		f.packets = append(f.packets, bytes.Clone(raw))
		f.blocked = sees(f.packets)
	}
	return f.blocked
}

// untouched counts the connections to a site that begin with its hello as the program has sent it: no fakes, nothing cut.
func (b *box) untouched(host string) (n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, f := range b.seen {
		var data []byte
		for _, raw := range f.packets[:min(len(f.packets), 2)] { // a big hello takes two
			p, _ := parsePacket(raw)
			data = append(data, p.payload()...)
			if h, ok := readHello(data); ok && !h.incomplete && h.host == host {
				n++
				break
			}
		}
	}
	return
}

// quicBox believes the first hello it can put together: every connection id is a connection of its own.
func quicBox(out [][]byte) bool {
	hellos := map[string]*cryptoData{}
	for _, b := range out {
		p, _ := parsePacket(b)
		data := p.payload()
		plain, initial := []byte(nil), false
		if len(data) >= 1200 {
			plain, initial = openQUIC(data)
		}
		if !initial {
			continue
		}
		id := string(data[6 : 6+int(data[5])])
		if hellos[id] == nil {
			hellos[id] = &cryptoData{}
		}
		hellos[id].add(plain)
		if host := hellos[id].name(); host != "" {
			return host == blocked
		}
	}
	return false
}
func certificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{blocked, "img.blocked.example", free}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// site answers with a page, or with the hash of what it was sent.
func (p *place) site(t *testing.T, cert tls.Certificate) {
	t.Helper()
	page := bytes.Repeat([]byte("0123456789abcdef"), 8<<10)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			h := sha256.New()
			_, _ = io.Copy(h, r.Body)
			_, _ = io.WriteString(w, hex.EncodeToString(h.Sum(nil)))
			return
		}
		_, _ = w.Write(page)
	})
	for _, ip := range []netip.Addr{p.four, p.six} {
		if !ip.IsValid() {
			continue
		}
		if err := p.inside(func() error {
			l, err := net.Listen("tcp", netip.AddrPortFrom(ip, p.tcp).String())
			if err != nil {
				return err
			}
			s := &http.Server{Handler: handler, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
			go func() { _ = s.ServeTLS(l, "", "") }()
			t.Cleanup(func() { _ = s.Close() })
			pc, err := net.ListenPacket("udp", netip.AddrPortFrom(ip, p.quic).String())
			if err != nil {
				return err
			}
			q, err := quic.Listen(pc, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}, nil)
			if err != nil {
				return err
			}
			go func() {
				for {
					if _, err := q.Accept(context.Background()); err != nil {
						return
					}
				}
			}()
			t.Cleanup(func() { _ = q.Close(); _ = pc.Close() })
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

type real struct {
	*place
	box    *box
	engine *Engine
	wire   Wire
	prober *Prober
	roots  *x509.CertPool
}

func newReal(t *testing.T) *real {
	t.Helper()
	if os.Getenv("UNICONNECT_WIRE") == "" {
		t.Skip("only on a machine made for tests")
	}
	r := &real{place: newPlace(t)}
	cert, roots := certificate(t)
	r.site(t, cert)
	w, err := r.place.box()
	if err != nil {
		t.Fatal("the box: ", err)
	}
	r.box = &box{w: w}
	r.box.set(nil)
	go r.box.run()
	t.Cleanup(func() { _ = w.Close() })
	r.engine = NewEngine()
	r.engine.Match = func(f Flow) string {
		if strings.HasSuffix(f.Host, "blocked.example") || f.Voice {
			return "svc"
		}
		return ""
	}
	if r.wire, err = OpenWire(r.place.wire); err != nil {
		t.Fatal("our wire: ", err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = r.engine.Run(r.wire) }()
	t.Cleanup(func() { _ = r.wire.Close(); <-done })
	r.roots = roots
	r.prober = r.proberOf(r.four)
	return r
}

func (r *real) proberOf(ip netip.Addr) *Prober {
	return &Prober{Direct: &uni.Direct{}, RootCAs: r.roots, Lookup: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{ip}, nil }}
}

func (r *real) link(host, part string) string {
	port := r.tcp
	if part == Quic {
		port = r.quic
	}
	return fmt.Sprintf("https://%s:%d/", host, port)
}

const tryTime = 1500 * time.Millisecond

func (r *real) try(p *Prober, part, host string, how *Strategy) error {
	ctx, cancel := context.WithTimeout(context.Background(), tryTime)
	defer cancel()
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	var network string
	var port uint16
	err := p.Try(ctx, part, r.link(host, part), func(n string, local uint16) {
		network, port = n, local
		r.engine.test(n, local, "svc", how, func() { stop(errUnfit) })
	})
	r.engine.Forget(network, port)
	if err != nil && context.Cause(ctx) == errUnfit {
		return errUnfit
	}
	return err
}

// ordinary is a program that knows nothing about us.
func (r *real) ordinary() *http.Client {
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: r.roots},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", netip.AddrPortFrom(r.four, r.tcp).String())
		}}}
}

func boxNames() []string {
	names := make([]string, 0, len(boxes))
	for name := range boxes {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func TestRealStrategies(t *testing.T) {
	r := newReal(t)
	for _, name := range boxNames() {
		r.box.set(boxes[name])
		err := r.try(r.prober, Web, blocked, nil)
		for i := 0; err == nil && i < 3; i++ { // Chrome shuffles its hello: now and then the name is cut by the end of a packet
			err = r.try(r.prober, Web, blocked, nil)
		}
		if err == nil {
			t.Errorf("the box %q does not block: the test proves nothing", name)
		}
		if err := r.try(r.prober, Web, free, nil); err != nil {
			t.Errorf("the box %q blocks another site too: %v", name, err)
		}
	}
	opens := map[string]int{}
	for i := range tcpStrategies {
		s := &tcpStrategies[i]
		// without a box: the site has to understand everything
		r.box.set(nil)
		unfit := false
		for _, ip := range []netip.Addr{r.four, r.six} {
			if !ip.IsValid() {
				continue
			}
			err := r.try(r.proberOf(ip), Web, blocked, s)
			if unfit = err == errUnfit; !unfit && err != nil {
				t.Errorf("%s spoils the connection to %s: %v", s.ID, ip, err)
			}
		}
		if unfit {
			t.Logf("REAL %-14s does not suit this system", s.ID)
			continue
		}
		var good []string
		for _, name := range boxNames() {
			r.box.set(boxes[name])
			if err := r.try(r.prober, Web, blocked, s); err == nil {
				good = append(good, name)
				opens[name]++
			}
		}
		t.Logf("REAL %-14s gets through: %v", s.ID, good)
		if len(good) == 0 {
			t.Errorf("%s gets through no box", s.ID)
		}
	}
	for _, name := range boxNames() {
		if opens[name] == 0 {
			t.Errorf("nothing gets through the box %q", name)
		}
	}
}

func TestRealSearch(t *testing.T) {
	r := newReal(t)
	for _, name := range boxNames() {
		t.Run(name, func(t *testing.T) {
			other := boxesFor("img.blocked.example")[name]
			r.box.set(func(out [][]byte) bool { return boxes[name](out) || other(out) })
			store := OpenStore("")
			p := NewPicker(r.engine, Env{Try: r.prober.Try, Network: func() string { return "here" }, Control: []string{r.link(free, Web)}, Log: func(s string) { t.Log("REAL " + s) }}, store,
				[]Service{{ID: "svc", Probes: []string{r.link(blocked, Web), r.link("img.blocked.example", Web)}}}, Limits{Probe: tryTime})
			defer p.Close()
			s, err := p.Pick(context.Background(), "svc")
			if err != nil || s.Parts[Web].State != StateFound {
				t.Fatalf("%+v %v", s, err)
			}
			// now a program that knows nothing: a page, and a megabyte the other way
			c := r.ordinary()
			resp, err := c.Get("https://" + blocked + "/")
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || len(b) != 128<<10 {
				t.Errorf("%d bytes, %v", len(b), err)
			}
			data := make([]byte, 1<<20)
			_, _ = rand.Read(data)
			if resp, err = c.Post("https://"+blocked+"/", "text/plain", bytes.NewReader(data)); err != nil {
				t.Fatal(err)
			}
			b, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if want := sha256.Sum256(data); string(b) != hex.EncodeToString(want[:]) {
				t.Error("the site has got something else")
			}
			if n := r.engine.Treated("svc"); n < 2 {
				t.Errorf("treated %d connections", n)
			}
			was := r.box.untouched(free)
			if resp, err = c.Get("https://" + free + "/"); err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if n := r.box.untouched(free) - was; n != 1 {
				t.Errorf("a connection to another site was changed: %d of one have come as they were", n)
			}
			if n := r.box.untouched(blocked); n > 1 { // the first attempt of the search goes without tricks
				t.Errorf("%d connections to the blocked site have come without tricks", n)
			}
			// a second search in the same network is one attempt
			if s, err = p.Pick(context.Background(), "svc"); err != nil || !s.Parts[Web].Known || s.Parts[Web].Attempts != 1 {
				t.Errorf("%+v %v", s, err)
			}
		})
	}
	// the wire is gone: everything is as it was before
	looks := func([][]byte) bool { return false }
	how := find(tcpStrategies, "disorder")
	r.box.set(looks)
	if err := r.try(r.prober, Web, blocked, how); err != nil || r.box.untouched(blocked) != 0 {
		t.Errorf("before the end: %d connections have come without tricks, %v", r.box.untouched(blocked), err)
	}
	_ = r.wire.Close()
	r.box.set(nil)
	if resp, err := r.ordinary().Get("https://" + blocked + "/"); err != nil {
		t.Errorf("after the end: %v", err)
	} else {
		_ = resp.Body.Close()
	}
	r.box.set(looks)
	if err := r.try(r.prober, Web, blocked, how); err != nil || r.box.untouched(blocked) != 1 {
		t.Errorf("after the end %d connections of one have come without tricks, %v", r.box.untouched(blocked), err)
	}
}

func TestRealQUIC(t *testing.T) {
	r := newReal(t)
	if err := r.try(r.prober, Quic, blocked, nil); err != nil {
		t.Fatalf("without a box: %v", err)
	}
	r.box.set(quicBox)
	if err := r.try(r.prober, Quic, blocked, nil); err == nil {
		t.Error("the box does not block: the test proves nothing")
	}
	if err := r.try(r.prober, Quic, free, nil); err != nil {
		t.Errorf("the box blocks another site too: %v", err)
	}
	good := 0
	for i := range quicStrategies {
		s := &quicStrategies[i]
		r.box.set(nil)
		err := r.try(r.prober, Quic, blocked, s)
		if s.Refuse {
			if err == nil {
				t.Error("QUIC works although it is off")
			}
			continue
		}
		if err != nil {
			t.Errorf("%s spoils the connection: %v", s.ID, err)
		}
		r.box.set(quicBox)
		if err = r.try(r.prober, Quic, blocked, s); err == nil {
			good++
		}
		t.Logf("REAL %-11s gets through the box: %v", s.ID, err == nil)
	}
	if good == 0 {
		t.Error("nothing gets through")
	}
}

func TestRealVoice(t *testing.T) {
	r := newReal(t)
	got := make(chan []byte, 100)
	server := netip.AddrPortFrom(r.four, 40010)
	if err := r.inside(func() error {
		pc, err := net.ListenPacket("udp", server.String())
		for i := 0; err != nil && i < 20; i++ { // Windows keeps ranges of ports for itself, other ones after every start
			server = netip.AddrPortFrom(r.four, server.Port()+500)
			pc, err = net.ListenPacket("udp", server.String())
		}
		if err != nil {
			return err
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			for {
				b := make([]byte, 2000)
				n, _, err := pc.ReadFrom(b)
				if err != nil {
					return
				}
				got <- b[:n]
			}
		}()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.engine.Set("svc", Voice, &voiceStrategy)
	c, err := net.Dial("udp", server.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	stun := []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	if _, err := c.Write(stun); err != nil {
		t.Fatal(err)
	}
	for i := range voiceStrategy.Fakes[0].Repeat + 1 {
		select {
		case b := <-got:
			if last := i == voiceStrategy.Fakes[0].Repeat; last != bytes.Equal(b, stun) {
				t.Errorf("packet %d has %d bytes", i, len(b))
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("only %d packets have come", i)
		}
	}
	if _, err := c.Write([]byte("voice itself")); err != nil {
		t.Fatal(err)
	}
	if b := <-got; string(b) != "voice itself" {
		t.Errorf("%q", b)
	}
}

// Packets inside of a machine never meet a network card, a router or the server of a big site. So every strategy also goes
// to real sites that nobody blocks here: they have to open as always.
func TestOutside(t *testing.T) {
	if os.Getenv("UNICONNECT_OUTSIDE") == "" {
		t.Skip("only on a machine made for tests")
	}
	w, err := OpenWire(WireOptions{Driver: os.Getenv("WINDIVERT_DIR")})
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine()
	done := make(chan struct{})
	go func() { defer close(done); _ = e.Run(w) }()
	defer func() { _ = w.Close(); <-done }()
	p := &Prober{Direct: &uni.Direct{}}
	try := func(link string, how *Strategy) error {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		ctx, stop := context.WithCancelCause(ctx)
		defer stop(nil)
		var port uint16
		err := p.Try(ctx, Web, link, func(n string, local uint16) {
			port = local
			e.test(n, local, "svc", how, func() { stop(errUnfit) })
		})
		e.Forget("tcp", port)
		if err != nil && context.Cause(ctx) == errUnfit {
			return errUnfit
		}
		return err
	}
	links := slices.Clone(Control) // everything that comes with the core
	for _, s := range Known {
		links = append(links, s.Probes...)
	}
	links = append(links, "https://github.com/", "https://www.wikipedia.org/")
	slices.Sort(links)
	var sites []string
	for _, link := range links {
		if err := try(link, nil); err != nil {
			t.Logf("REAL %s does not open without any tricks: %v", link, err)
			continue
		}
		sites = append(sites, link)
	}
	t.Logf("REAL without tricks: %d of %d", len(sites), len(links))
	if len(sites) < len(links)-2 {
		t.Error("too many of the built-in links do not open")
	}
	for _, s := range tcpStrategies {
		var mu sync.Mutex
		var good, bad []string
		var wg sync.WaitGroup
		unfit := false
		for _, site := range sites {
			wg.Go(func() {
				err := try(site, &s)
				mu.Lock()
				defer mu.Unlock()
				switch err {
				case nil:
					good = append(good, site)
				case errUnfit:
					unfit = true
				default:
					bad = append(bad, site)
				}
			})
		}
		wg.Wait()
		slices.Sort(good)
		slices.Sort(bad)
		if unfit {
			t.Logf("REAL %-15s does not suit", s.ID)
			continue
		}
		t.Logf("REAL %-14s opens %d of %d %s", s.ID, len(good), len(sites), strings.Join(bad, " "))
		allowed := 1 // the network
		if s.Cut != nil && s.Cut.Overlap > 0 {
			allowed = 3 // known, see tcpStrategies
		}
		if len(bad) > allowed {
			t.Errorf("%s spoils %v", s.ID, bad)
		}
	}
}
