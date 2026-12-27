package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// server answers over UDP, TCP, TLS and HTTPS on addresses of this machine and counts the questions.
type server struct {
	udp, tcp, tls, https string
	n                    atomic.Int32
	silent, refuse       atomic.Bool
	last                 atomic.Pointer[mdns.Msg]
	ttl                  uint32
	roots                *x509.CertPool
}

func (s *server) ServeDNS(w mdns.ResponseWriter, q *mdns.Msg) {
	if r := s.answer(q, w.RemoteAddr().Network() == "udp"); r != nil {
		_ = w.WriteMsg(r)
	}
}

func (s *server) answer(q *mdns.Msg, udp bool) *mdns.Msg {
	s.n.Add(1)
	s.last.Store(q.Copy())
	if s.silent.Load() {
		return nil
	}
	r := (&mdns.Msg{}).SetReply(q)
	if s.refuse.Load() {
		r.Rcode = mdns.RcodeRefused
		return r
	}
	x := q.Question[0]
	h := mdns.RR_Header{Name: x.Name, Rrtype: x.Qtype, Class: mdns.ClassINET, Ttl: s.ttl}
	name := strings.ToLower(x.Name)
	switch {
	case strings.HasPrefix(name, "none."):
		r.Rcode = mdns.RcodeNameError
		r.Ns = []mdns.RR{&mdns.SOA{Hdr: mdns.RR_Header{Name: "example.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 60}, Ns: "a.", Mbox: "b.", Minttl: 60}}
	case strings.HasPrefix(name, "big.") && udp:
		r.Truncated = true
	case x.Qtype == mdns.TypeA && !strings.HasPrefix(name, "six."):
		r.Answer = []mdns.RR{&mdns.A{Hdr: h, A: net.IPv4(192, 0, 2, 1)}}
	case x.Qtype == mdns.TypeAAAA:
		r.Answer = []mdns.RR{&mdns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::1")}}
	case x.Qtype == mdns.TypeHTTPS:
		r.Answer = []mdns.RR{&mdns.HTTPS{SVCB: mdns.SVCB{Hdr: h, Priority: 1, Target: ".", Value: []mdns.SVCBKeyValue{&mdns.SVCBAlpn{Alpn: []string{"h3"}},
			&mdns.SVCBIPv4Hint{Hint: []net.IP{net.IPv4(192, 0, 2, 1).To4()}}, &mdns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2001:db8::1")}}}}}}
	}
	return r
}

func start(t *testing.T) *server {
	t.Helper()
	s := &server{ttl: 300, roots: x509.NewCertPool()}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"dns.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	s.roots.AddCert(leaf)
	secure := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"dot", "h2", "http/1.1"}}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl, err := tls.Listen("tcp", "127.0.0.1:0", secure)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []*mdns.Server{{PacketConn: pc, Handler: s}, {Listener: l, Handler: s}, {Listener: tl, Handler: s}} {
		up := make(chan struct{})
		x.NotifyStartedFunc = func() { close(up) }
		go func() { _ = x.ActivateAndServe() }()
		<-up
		t.Cleanup(func() { _ = x.Shutdown() })
	}
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		q := &mdns.Msg{}
		if q.Unpack(b) != nil || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != "application/dns-message" || r.ProtoMajor != 2 || q.Id != 0 {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		a := s.answer(q, false)
		if a == nil {
			<-r.Context().Done()
			return
		}
		b, _ = a.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(b)
	}))
	web.TLS, web.EnableHTTP2 = secure.Clone(), true
	web.TLS.NextProtos = nil
	web.StartTLS()
	t.Cleanup(web.Close)
	s.udp, s.tcp, s.tls, s.https = pc.LocalAddr().String(), "tcp://"+l.Addr().String(), "tls://"+tl.Addr().String(), "https://"+web.Listener.Addr().String()+"/dns-query"
	return s
}

// ways remembers which route was used, and how many times something was opened over it.
type ways struct {
	mu     sync.Mutex
	opened map[string]int
}

type oneWay struct {
	uni.Direct
	w    *ways
	name string
}

func (o *oneWay) note() {
	o.w.mu.Lock()
	defer o.w.mu.Unlock()
	o.w.opened[o.name]++
}

func (o *oneWay) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	o.note()
	if to.Host == "dns.test" {
		to = uni.NewTarget("127.0.0.1", to.Port)
	}
	return o.Direct.DialTCP(ctx, to)
}

func (o *oneWay) ListenUDP(ctx context.Context, to uni.Target) (uni.PacketConn, error) {
	o.note()
	return o.Direct.ListenUDP(ctx, to)
}

func (w *ways) count(name string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.opened[name]
}

func resolver(t *testing.T, s *server, cfg Config) (*Resolver, *ways) {
	t.Helper()
	w := &ways{opened: map[string]int{}}
	r, err := New(cfg, Env{RootCAs: s.roots, Dial: func(name string) (uni.Dialer, error) { return &oneWay{w: w, name: name}, nil },
		System: func(_ context.Context, q *mdns.Msg) (*mdns.Msg, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.opened["system"]++
			return (&mdns.Msg{}).SetReply(q), nil
		}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r, w
}

func question(name string, typ uint16) *mdns.Msg { return (&mdns.Msg{}).SetQuestion(name, typ) }

func ask(t *testing.T, r *Resolver, name string, typ uint16, d route.Decision) *mdns.Msg {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	q := question(name, typ)
	a, err := r.Exchange(ctx, q, d)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if a.Id != q.Id || len(a.Question) != 1 || a.Question[0] != q.Question[0] {
		t.Fatalf("%s: the answer is to %v", name, a.Question)
	}
	return a
}

func TestServers(t *testing.T) {
	s := start(t)
	for kind, link := range map[string]string{"udp": s.udp, "udp with a scheme": "udp://" + s.udp, "tcp": s.tcp, "tls": s.tls, "https": s.https,
		"tls by name": strings.Replace(s.tls, "127.0.0.1", "dns.test", 1), "https by name": strings.Replace(s.https, "127.0.0.1", "dns.test", 1)} {
		t.Run(kind, func(t *testing.T) {
			r, w := resolver(t, s, Config{Profiles: []Profile{{ID: "p", Servers: []Server{{URL: link}}}}, Default: "p"})
			d := route.Decision{Route: "nl"}
			before := s.n.Load()
			a := ask(t, r, "Claude.AI.", mdns.TypeA, d)
			if len(a.Answer) != 1 || a.Answer[0].(*mdns.A).A.String() != "192.0.2.1" || a.Answer[0].Header().Ttl != 300 {
				t.Fatal(a)
			}
			ask(t, r, "claude.ai.", mdns.TypeA, d) // from the cache, whatever the letters
			if n := s.n.Load() - before; n != 1 {
				t.Fatalf("the server was asked %d times", n)
			}
			ask(t, r, "two.example.", mdns.TypeA, d)
			ask(t, r, "three.example.", mdns.TypeA, d)
			if n := w.count("nl"); n != 1 {
				t.Errorf("%d connections for three questions one after another", n)
			}
			r.Reset()
			ask(t, r, "claude.ai.", mdns.TypeA, d)
			if n := w.count("nl"); n != 2 {
				t.Errorf("%d connections, a new one is needed after the network has changed", n)
			}
		})
	}
}

func TestUnknownCertificate(t *testing.T) {
	s := start(t)
	s.roots = x509.NewCertPool()
	for _, link := range []string{s.tls, s.https} {
		r, _ := resolver(t, s, Config{Profiles: []Profile{{ID: "p", Servers: []Server{{URL: link}}}}, Default: "p"})
		if a, err := r.Exchange(context.Background(), question("a.example.", mdns.TypeA), route.Decision{Route: "nl"}); err == nil {
			t.Errorf("%s: believed a server with a strange certificate: %v", link, a)
		}
	}
}

func TestTruncated(t *testing.T) {
	s := start(t)
	r, _ := resolver(t, s, Config{Profiles: []Profile{{ID: "p", Servers: []Server{{URL: s.udp}}}}, Default: "p"})
	// the test server has other ports for UDP and TCP
	u, err := r.upstream(way{"p", "nl"}, r.profiles["p"])
	if err != nil {
		t.Fatal(err)
	}
	c, _ := newClient(Server{URL: s.tcp}, &uni.Direct{}, nil)
	u.clients[0].(*udpClient).tcp = c.(*streamClient)
	if a := ask(t, r, "big.example.", mdns.TypeA, route.Decision{Route: "nl"}); a.Truncated || len(a.Answer) != 1 {
		t.Fatal(a)
	}
}

// The questions of a service go where the service goes, and the answers are not mixed up.
func TestRoutes(t *testing.T) {
	s := start(t)
	r, w := resolver(t, s, Config{Profiles: []Profile{{ID: "ai", Servers: []Server{{URL: s.tcp}}}, {ID: "fixed", Servers: []Server{{URL: s.tcp}}, Via: "home"}, {ID: "main", Servers: []Server{{URL: s.tcp}}}},
		Default: "main"})
	ask(t, r, "claude.ai.", mdns.TypeA, route.Decision{Route: "nl", DNS: "ai"})
	ask(t, r, "claude.ai.", mdns.TypeA, route.Decision{Route: "us", DNS: "ai"})
	ask(t, r, "claude.ai.", mdns.TypeA, route.Decision{Route: "us", DNS: "fixed"})
	ask(t, r, "claude.ai.", mdns.TypeA, route.Decision{Route: "us"})
	if s.n.Load() != 4 {
		t.Errorf("the server was asked %d times: another profile or route is another answer", s.n.Load())
	}
	if w.count("nl") != 1 || w.count("us") != 2 || w.count("home") != 1 || w.count("direct")+w.count("system") != 0 {
		t.Errorf("routes: %v", w.opened)
	}
}

func TestPlan(t *testing.T) {
	r, _ := resolver(t, &server{}, Config{Profiles: []Profile{{ID: "ai", Servers: []Server{{URL: "1.1.1.1"}}}, {ID: "ru", Servers: []Server{{URL: "77.88.8.8"}}, Via: "direct"}},
		Local: route.List{"corp.example"}, Hosts: map[string]route.List{"pinned.example": {"192.0.2.9"}}})
	nl := route.Decision{Route: "nl", Level: route.LevelDefault}
	for _, c := range []struct {
		name         string
		d            route.Decision
		profile, via string
	}{
		{"a.example", nl, "cloudflare", "nl"},
		{"a.example", route.Decision{Route: "direct"}, "system", ""},
		{"a.example", route.Decision{Route: "direct", DNS: "ru"}, "ru", "direct"},
		{"claude.ai", route.Decision{Route: "nl", DNS: "ai", Level: route.LevelService}, "ai", "nl"},
		{"claude.ai", route.Decision{Route: "nl", DNS: "ru", Level: route.LevelService}, "ru", "direct"},
		{"a.example", route.Decision{Route: "block"}, "block", ""},
		{"nas", nl, "system", ""},
		{"printer.local", nl, "system", ""},
		{"router.lan.", nl, "system", ""},
		{"x.corp.example", nl, "system", ""},
		{"notcorp.example", nl, "cloudflare", "nl"},
		{"5.1.20.172.in-addr.arpa", nl, "system", ""},
		{"5.1.32.172.in-addr.arpa", nl, "cloudflare", "nl"},
		{"1.1.10.in-addr.arpa", nl, "system", ""},
		{"x.corp.example", route.Decision{Route: "nl", DNS: "ai", Level: route.LevelAddress}, "ai", "nl"}, // named in a rule
		{"nas", route.Decision{Route: "nl", DNS: "ai", Level: route.LevelApp}, "system", ""},
		{"Pinned.example", nl, "hosts", ""},
	} {
		if p, via := r.Plan(c.name, c.d); p != c.profile || via != c.via {
			t.Errorf("%s (%s): %s via %q, expected %s via %q", c.name, c.d.Route, p, via, c.profile, c.via)
		}
	}
	if a := ask(t, r, "pinned.example.", mdns.TypeA, nl); len(a.Answer) != 1 || a.Answer[0].(*mdns.A).A.String() != "192.0.2.9" {
		t.Error(a)
	}
	if a := ask(t, r, "pinned.example.", mdns.TypeAAAA, nl); len(a.Answer) != 0 || a.Rcode != mdns.RcodeSuccess {
		t.Error(a)
	}
	if a := ask(t, r, "ads.example.", mdns.TypeA, route.Decision{Route: "block"}); a.Rcode != mdns.RcodeNameError || len(a.Answer) != 0 {
		t.Error(a)
	}
}

func TestAddressKinds(t *testing.T) {
	s := start(t)
	d := route.Decision{Route: "nl"}
	for _, c := range []struct {
		ip, name string
		a, aaaa  int
		hints    string // what is left in HTTPS records
	}{
		{Both, "a.example.", 1, 1, "46"}, {Only4, "a.example.", 1, 0, "4"}, {Only6, "a.example.", 0, 1, "6"},
		{Prefer4, "a.example.", 1, 0, "4"}, {Prefer4, "six.example.", 0, 1, "4"}, {Prefer6, "a.example.", 0, 1, "6"},
	} {
		r, _ := resolver(t, s, Config{Profiles: []Profile{{ID: "p", Servers: []Server{{URL: s.tcp}}, IP: c.ip}}, Default: "p"})
		if a, b := ask(t, r, c.name, mdns.TypeA, d), ask(t, r, c.name, mdns.TypeAAAA, d); len(a.Answer) != c.a || len(b.Answer) != c.aaaa || a.Rcode+b.Rcode != 0 {
			t.Errorf("%s %s: %d IPv4 and %d IPv6 addresses", c.ip, c.name, len(a.Answer), len(b.Answer))
		}
		for range 2 { // from the server and from the cache
			got := ""
			for _, v := range ask(t, r, "a.example.", mdns.TypeHTTPS, d).Answer[0].(*mdns.HTTPS).Value {
				got += map[mdns.SVCBKey]string{mdns.SVCB_IPV4HINT: "4", mdns.SVCB_IPV6HINT: "6"}[v.Key()]
			}
			if got != c.hints {
				t.Errorf("%s: hints %s", c.ip, got)
			}
		}
	}
}

func TestNextServer(t *testing.T) {
	a, b := start(t), start(t)
	b.roots = a.roots
	r, w := resolver(t, a, Config{Profiles: []Profile{{ID: "p", Servers: []Server{{URL: a.tcp}, {URL: b.tcp}}}}, Default: "p"})
	d := route.Decision{Route: "nl"}
	a.refuse.Store(true)
	ask(t, r, "one.example.", mdns.TypeA, d)
	if a.n.Load() != 1 || b.n.Load() != 1 {
		t.Fatalf("asked %d and %d times", a.n.Load(), b.n.Load())
	}
	ask(t, r, "two.example.", mdns.TypeA, d) // the one that works is asked first now
	if a.n.Load() != 1 || b.n.Load() != 2 {
		t.Fatalf("asked %d and %d times", a.n.Load(), b.n.Load())
	}
	a.refuse.Store(false)
	b.silent.Store(true)
	begun := time.Now()
	ask(t, r, "three.example.", mdns.TypeA, d)
	if took := time.Since(begun); took > 4*time.Second {
		t.Errorf("a silent server has cost %s", took)
	}
	if w.count("direct")+w.count("system") != 0 {
		t.Errorf("the question went another way: %v", w.opened)
	}
	a.refuse.Store(true)
	b.silent.Store(false)
	b.refuse.Store(true)
	if x := ask(t, r, "four.example.", mdns.TypeA, d); x.Rcode != mdns.RcodeRefused {
		t.Errorf("everybody refuses, the answer is %s", mdns.RcodeToString[x.Rcode])
	}
}

func TestCache(t *testing.T) {
	s := start(t)
	s.ttl = 2
	r, _ := resolver(t, s, Config{Profiles: []Profile{{ID: "p", Servers: []Server{{URL: s.tcp}}}, {ID: "long", Servers: []Server{{URL: s.tcp}}, MinTTL: 600}}, Default: "p"})
	d := route.Decision{Route: "nl"}
	ask(t, r, "a.example.", mdns.TypeA, d)
	time.Sleep(1100 * time.Millisecond)
	if a := ask(t, r, "a.example.", mdns.TypeA, d); a.Answer[0].Header().Ttl != 1 || s.n.Load() != 1 {
		t.Errorf("after a second: ttl %d, asked %d times", a.Answer[0].Header().Ttl, s.n.Load())
	}
	time.Sleep(1100 * time.Millisecond)
	if ask(t, r, "a.example.", mdns.TypeA, d); s.n.Load() != 2 {
		t.Errorf("an old answer: asked %d times", s.n.Load())
	}
	if a := ask(t, r, "a.example.", mdns.TypeA, route.Decision{Route: "nl", DNS: "long"}); a.Answer[0].Header().Ttl != 600 {
		t.Errorf("min_ttl: %d", a.Answer[0].Header().Ttl)
	}
	before := s.n.Load()
	for range 3 {
		if a := ask(t, r, "none.example.", mdns.TypeA, d); a.Rcode != mdns.RcodeNameError {
			t.Fatal(a)
		}
	}
	if n := s.n.Load() - before; n != 1 {
		t.Errorf("a name that does not exist was asked for %d times", n)
	}
	before = s.n.Load()
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() { _, _ = r.Exchange(context.Background(), question("many.example.", mdns.TypeA), d) })
	}
	wg.Wait()
	if n := s.n.Load() - before; n != 1 {
		t.Errorf("50 equal questions at once became %d", n)
	}
}

// Nothing about who asks gets out.
func TestPrivacy(t *testing.T) {
	s := start(t)
	r, _ := resolver(t, s, Config{Profiles: []Profile{{ID: "p", Servers: []Server{{URL: s.https}}}}, Default: "p"})
	q := question("a.example.", mdns.TypeA)
	q.SetEdns0(1232, true)
	q.IsEdns0().Option = append(q.IsEdns0().Option, &mdns.EDNS0_SUBNET{Code: mdns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(203, 0, 113, 0)})
	if _, err := r.Exchange(context.Background(), q, route.Decision{Route: "nl"}); err != nil {
		t.Fatal(err)
	}
	if o := s.last.Load().IsEdns0(); o == nil || !o.Do() || len(o.Option) != 0 {
		t.Errorf("the server got %v", o)
	}
	if len(q.IsEdns0().Option) != 1 {
		t.Error("the question of the program was changed")
	}
}

func TestGivesUp(t *testing.T) {
	s := start(t)
	s.silent.Store(true)
	for _, link := range []string{s.udp, s.tcp, s.tls, s.https} {
		r, _ := resolver(t, s, Config{Profiles: []Profile{{ID: "p", Servers: []Server{{URL: link}}}}, Default: "p"})
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		begun := time.Now()
		_, err := r.Exchange(ctx, question("a.example.", mdns.TypeA), route.Decision{Route: "nl"})
		cancel()
		if took := time.Since(begun); err == nil || took > 2*time.Second {
			t.Errorf("%s: %v after %s", link, err, took)
		}
		s.silent.Store(false) // the next question is not hurt by the previous one
		if a, err := r.Exchange(context.Background(), question("b.example.", mdns.TypeA), route.Decision{Route: "nl"}); err != nil || len(a.Answer) != 1 {
			t.Errorf("%s: the next question: %v", link, err)
		}
		s.silent.Store(true)
	}
}

func TestConfig(t *testing.T) {
	var c Config
	if err := json.Unmarshal([]byte(`{"profiles": [{"id": "a", "servers": ["tls://1.1.1.1", {"url": "https://dns.google/dns-query", "ip": ["8.8.8.8"]}]}], "default": "a", "hosts": {"x.example": "192.0.2.1"}}`), &c); err != nil {
		t.Fatal(err)
	}
	if s := c.Profiles[0].Servers; s[0].URL != "tls://1.1.1.1" || s[1].IP[0] != "8.8.8.8" {
		t.Fatalf("%+v", c)
	}
	if _, err := New(c, Env{}, nil); err != nil {
		t.Fatal(err)
	}
	one := func(p Profile) Config { return Config{Profiles: []Profile{p}} }
	for want, c := range map[string]Config{
		"no servers":              one(Profile{ID: "a"}),
		"reserved":                one(Profile{ID: "system", Servers: []Server{{URL: "1.1.1.1"}}}),
		"is not supported":        one(Profile{ID: "a", Servers: []Server{{URL: "quic://1.1.1.1"}}}),
		"is not a DNS server":     one(Profile{ID: "a", Servers: []Server{{URL: "https://"}}}),
		"is not an IP address":    one(Profile{ID: "a", Servers: []Server{{URL: "1.1.1.1", IP: []string{"x"}}}}),
		"ip is prefer4":           one(Profile{ID: "a", Servers: []Server{{URL: "1.1.1.1"}}, IP: "v4"}),
		"there is no server or":   one(Profile{ID: "a", Servers: []Server{{URL: "1.1.1.1"}}, Via: "nowhere"}),
		"there is no profile":     {Default: "nosuch"},
		"\"x\" is not an address": {Hosts: map[string]route.List{"a": {"x"}}},
	} {
		if _, err := New(c, Env{}, func(string) bool { return false }); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	for _, s := range []string{"2606:4700:4700::1111", "[2606:4700:4700::1111]:53", "1.1.1.1:5353", "udp://dns.example"} {
		if _, err := newClient(Server{URL: s}, nil, nil); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}
