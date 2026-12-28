package unicore

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/parewes/uniconnect-core/v2/internal/nettest"
	"github.com/parewes/uniconnect-core/v2/uni/adaptive"
)

// The whole core with a box on the way that drops everything with the name of the forum in it.
type adaptiveRig struct {
	t         *testing.T
	inst      *Instance
	in        int
	dns, ca   string
	state     string
	roots     *x509.CertPool
	inbounds  []any
	siteAddr  string
	forumLink string
}

// adaptiveCertificate is one for all tests: a process reads the certificates it trusts only once.
var adaptiveCertificate = sync.OnceValues(func() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"media.forum.example", "free.example", "claude.ai"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
})

func newAdaptiveRig(t *testing.T) *adaptiveRig {
	t.Helper()
	if os.Getenv("UNICONNECT_WIRE") == "" {
		t.Skip("only on a machine made for tests")
	}
	nettest.New(t)
	r := &adaptiveRig{t: t, in: freePort(t), siteAddr: nettest.Four.String() + ":443", forumLink: "https://media.forum.example/"}
	dir := t.TempDir()
	r.ca, r.state = filepath.Join(dir, "ca.pem"), filepath.Join(dir, "adaptive.json")

	made, err := adaptiveCertificate()
	if err != nil {
		t.Fatal(err)
	}
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: made.Certificate[0]})
	if err := os.WriteFile(r.ca, pemCert, 0o644); err != nil {
		t.Fatal(err)
	}
	r.roots = x509.NewCertPool()
	r.roots.AppendCertsFromPEM(pemCert)
	// the core trusts what the system trusts, see the variable in the documentation of crypto/x509
	first := os.Getenv("SSL_CERT_FILE")
	if first == "" {
		t.Fatal("SSL_CERT_FILE has to name a file that this test may write")
	}
	if err := os.WriteFile(first, pemCert, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := nettest.Inside(func() error {
		l, err := net.Listen("tcp", r.siteAddr)
		if err != nil {
			return err
		}
		s := &http.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{made}},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprintf(w, "hello from %s", r.Host) })}
		go func() { _ = s.ServeTLS(l, "", "") }()
		t.Cleanup(func() { _ = s.Close() })
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	nettest.Block(t, "media.forum.example")

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &mdns.Server{Listener: l, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, q *mdns.Msg) {
		a := (&mdns.Msg{}).SetReply(q)
		if q.Question[0].Qtype == mdns.TypeA {
			a.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: nettest.Four.AsSlice()}}
		}
		_ = w.WriteMsg(a)
	})}
	go func() { _ = s.ActivateAndServe() }()
	t.Cleanup(func() { _ = s.Shutdown() })
	r.dns = "tcp://" + l.Addr().String()
	r.inbounds = []any{obj{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": r.in}}
	return r
}

func (r *adaptiveRig) config(on bool, rules ...any) []byte {
	cfg := obj{
		"version": 3, "log": obj{"level": "debug", "output": r.log()}, "inbounds": r.inbounds,
		"dns":      obj{"profiles": []any{obj{"id": "plain", "servers": []string{r.dns}}}, "default": "plain", "direct": "plain"},
		"services": []any{obj{"id": "forum", "match": "domain:forum.example", "route": "direct"}},
		"rules":    rules,
		"default":  "direct",
	}
	if on {
		cfg["adaptive"] = obj{"services": []string{"forum"}, "probes": obj{"forum": []string{r.forumLink}, "control": []string{"https://free.example/"}}, "state": r.state}
	}
	return mustJSON(r.t, cfg)
}

func (r *adaptiveRig) log() string { return filepath.Join(filepath.Dir(r.ca), "core.log") }

func (r *adaptiveRig) start() {
	r.t.Helper()
	inst, err := New(Options{Config: r.config(true), Memory: MemoryOptions{Keep: true}})
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() {
		_ = inst.Close()
		if r.t.Failed() {
			b, _ := os.ReadFile(r.log())
			r.t.Logf("the log of the core:\n%s", b[max(0, len(b)-6000):])
			for _, x := range [][]string{{"rule"}, {"route", "show", "table", "all"}, {"addr"}} {
				out, _ := exec.Command("ip", x...).CombinedOutput()
				r.t.Logf("ip %v:\n%s", x, out)
			}
		}
	})
	if err := inst.Start(); err != nil {
		r.t.Fatal(err)
	}
	r.inst = inst
}

func (r *adaptiveRig) found() adaptive.Result {
	r.t.Helper()
	again := 0
	for end := time.Now().Add(100 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		s := r.inst.Adaptive()
		if !s.On {
			r.t.Fatalf("it is off: %+v", s)
		}
		if x := s.Services[0]; !x.Searching && !x.At.IsZero() {
			res := x.Parts[adaptive.Web]
			if res.State != adaptive.StateFree || again == 3 {
				return res
			}
			// Chrome shuffles its hello. Now and then the name is cut by the end of a packet, and the box of the test misses it.
			again++
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			if err := r.inst.Adapt(ctx, "forum"); err != nil {
				r.t.Log(err)
			}
			cancel()
		}
		if time.Now().After(end) {
			r.t.Fatalf("it takes too long: %+v", s)
		}
	}
}

func (r *adaptiveRig) treated() int { return r.inst.Adaptive().Services[0].Treated }

// get opens a site the way a browser with a proxy does; without a proxy it goes wherever the system sends it.
func (r *adaptiveRig) get(host string, proxied bool) error {
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: r.roots}}
	if proxied {
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", r.in)})
	} else {
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", r.siteAddr)
		}
	}
	resp, err := (&http.Client{Transport: tr, Timeout: 4 * time.Second}).Get("https://" + host + "/")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if b, err := io.ReadAll(resp.Body); err != nil || string(b) != "hello from "+host {
		return fmt.Errorf("%q %w", b, err)
	}
	return nil
}

func TestAdaptiveCore(t *testing.T) {
	r := newAdaptiveRig(t)
	if err := r.get("media.forum.example", false); err == nil {
		t.Fatal("the site is not blocked: the test proves nothing")
	}
	r.start()
	res := r.found()
	t.Logf("REAL core: %s, attempts %d, %.1f s", res.Strategy, res.Attempts, res.Seconds)
	if res.State != adaptive.StateFound {
		t.Fatalf("%+v", res)
	}
	was := r.treated()
	if err := r.get("media.forum.example", true); err != nil {
		t.Errorf("the service: %v", err)
	}
	if n := r.treated(); n != was+1 {
		t.Errorf("%d connections were changed instead of one", n-was)
	}
	was = r.treated()
	for _, host := range []string{"free.example", "claude.ai"} {
		if err := r.get(host, true); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
	if n := r.treated(); n != was {
		t.Error("connections of others were changed")
	}
	// a program that does not use the proxy; and our own connection, which could be one to a server
	out, err := exec.Command("curl", "-sS", "--max-time", "6", "--cacert", r.ca, "--resolve", "media.forum.example:443:"+nettest.Four.String(), r.forumLink).CombinedOutput()
	if err != nil || string(out) != "hello from media.forum.example" {
		t.Errorf("past the proxy: %v: %s", err, out)
	}
	was = r.treated()
	if err := r.get("media.forum.example", false); err == nil || r.treated() != was {
		t.Errorf("a connection of the core itself was changed: %v", err)
	}

	// other rules, the same services: nothing is looked for again
	before := r.inst.Adaptive().Services[0].At
	if err := r.inst.Reload(r.config(true, obj{"domain": "ads.example", "route": "block"})); err != nil {
		t.Fatal(err)
	}
	if now := r.inst.Adaptive().Services[0]; !now.At.Equal(before) || now.Searching {
		t.Errorf("a new search after a reload: %+v", now)
	}
	if err := r.get("media.forum.example", true); err != nil {
		t.Errorf("after a reload: %v", err)
	}
	// not wanted any more
	if err := r.inst.Reload(r.config(false)); err != nil {
		t.Fatal(err)
	}
	if s := r.inst.Adaptive(); s.On || s.Problem != "" {
		t.Errorf("%+v", s)
	}
	if err := r.get("media.forum.example", true); err == nil {
		t.Error("packets are still changed")
	}
	if err := r.get("free.example", true); err != nil {
		t.Errorf("another site: %v", err)
	}
	// and again: the file knows
	if err := r.inst.Reload(r.config(true)); err != nil {
		t.Fatal(err)
	}
	if x := r.found(); !x.Known || x.Attempts != 1 || x.Strategy != res.Strategy {
		t.Errorf("not remembered: %+v", x)
	}
	if err := r.get("media.forum.example", true); err != nil {
		t.Errorf("in the end: %v", err)
	}
}

// The same with everything in the TUN of the core.
func TestAdaptiveTUN(t *testing.T) {
	r := newAdaptiveRig(t)
	r.inbounds = append(r.inbounds, obj{"type": "tun", "tag": "tun", "interface_name": "uctun0", "address": []string{"172.19.0.1/30"}, "auto_route": true, "stack": "gvisor"})
	r.start()
	if res := r.found(); res.State != adaptive.StateFound {
		t.Fatalf("%+v", res)
	}
	was := r.treated()
	for range 3 {
		if err := r.get("media.forum.example", false); err != nil { // the system sends it into the TUN
			t.Errorf("through the TUN: %v", err)
		}
	}
	if n := r.treated() - was; n != 3 {
		t.Errorf("%d connections of three were changed", n)
	}
	if err := r.get("free.example", false); err != nil {
		t.Errorf("another site: %v", err)
	}
	// voice: the packets reach the site
	got := make(chan string, 100)
	if err := nettest.Inside(func() error {
		pc, err := net.ListenPacket("udp", nettest.Four.String()+":50010")
		if err != nil {
			return err
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			for b := make([]byte, 2000); ; {
				n, from, err := pc.ReadFrom(b)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(b[:n], from)
				got <- string(b[:n])
			}
		}()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", nettest.Four.String()+":50010")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write([]byte("hello"))
	b := make([]byte, 100)
	if n, err := c.Read(b); err != nil || string(b[:n]) != "hello" {
		t.Errorf("UDP: %q %v", b[:n], err)
	}
}
