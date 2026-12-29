package unicore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/option"

	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// dnsServer3 answers over TCP and remembers what it was asked. Two names are on this machine, the others somewhere outside:
// the servers of the tests do not look at the address.
func dnsServer3(t *testing.T) (link string, asked *atomic.Pointer[[]string]) {
	t.Helper()
	asked = &atomic.Pointer[[]string]{}
	asked.Store(&[]string{})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &mdns.Server{Listener: l, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, q *mdns.Msg) {
		for {
			old := asked.Load()
			list := append(slices.Clone(*old), mdns.TypeToString[q.Question[0].Qtype]+" "+q.Question[0].Name)
			if asked.CompareAndSwap(old, &list) {
				break
			}
		}
		r := (&mdns.Msg{}).SetReply(q)
		if q.Question[0].Qtype == mdns.TypeA {
			ip := net.IPv4(198, 51, 100, 1)
			if n := q.Question[0].Name; n == "past.example." || n == "tunnel.example." {
				ip = net.IPv4(127, 0, 0, 1)
			}
			r.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: ip}}
		}
		_ = w.WriteMsg(r)
	})}
	go func() { _ = s.ActivateAndServe() }()
	t.Cleanup(func() { _ = s.Shutdown() })
	return "tcp://" + l.Addr().String(), asked
}

// config3 has the server a in the words of sing-box and the server b in our own.
func (r *rig) config3(dns string, claude string, rules ...any) obj {
	return obj{
		"version":  3,
		"log":      obj{"level": "error"},
		"inbounds": []any{obj{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": r.in}},
		"servers": []any{
			obj{"id": "a", "outbound": obj{"type": "socks", "server": "127.0.0.1", "server_port": r.a.port}},
			obj{"id": "b", "protocol": "socks", "address": "127.0.0.1", "port": r.b.port},
		},
		"groups": []any{obj{"id": "main", "type": "select", "members": []string{"a", "b"}, "default": "a"}},
		"dns": obj{"profiles": []any{obj{"id": "plain", "servers": []string{dns}}, obj{"id": "ai", "servers": []string{dns}, "ip": "only4"}},
			"default": "plain", "direct": "plain"},
		"services": []any{obj{"id": "claude", "route": claude, "dns": "ai"}},
		"rules": append([]any{
			obj{"name": "ads", "domain": "ads.example", "route": "block"},
			obj{"name": "past", "domain": "past.example", "route": "direct"},
			obj{"name": "tunnel", "ip": "127.0.0.0/8", "port": r.echo2, "route": "b"},
		}, rules...),
		"default":      "main",
		"experimental": obj{"clash_api": obj{"external_controller": fmt.Sprintf("127.0.0.1:%d", r.api), "secret": "s"}},
	}
}

func TestFormat3(t *testing.T) {
	r := newRig(t)
	dns, asked := dnsServer3(t)
	r.start(r.config3(dns, "b"))

	went := func(what string, f func()) (a, b int64) {
		t.Helper()
		a, b = r.a.n.Load(), r.b.n.Load()
		f()
		a, b = r.a.n.Load()-a, r.b.n.Load()-b
		t.Logf("%s: %d through a, %d through b", what, a, b)
		return
	}
	// some: at least one, because questions to DNS go the same way; any: not checked
	const some, anyNumber = -1, -2
	ok := func(n, want int64) bool { return n == want || want == some && n > 0 || want == anyNumber }
	expect := func(what string, wantA, wantB int64, f func()) {
		t.Helper()
		if a, b := went(what, f); !ok(a, wantA) || !ok(b, wantB) {
			t.Errorf("%s: %d through a and %d through b, expected %d and %d", what, a, b, wantA, wantB)
		}
	}
	var viaA, viaB, past net.Conn
	// there is a rule about addresses, so the address is looked up first, and that question goes with the service
	expect("the service", 0, some, func() { viaB = r.open("claude.ai", r.echo1, "x") })
	expect("everything else", some, 0, func() { viaA = r.open("other.example", r.echo1, "x") })
	expect("past the servers", 0, 0, func() { past = r.open("past.example", r.echo1, "x") })
	expect("this machine", 0, 0, func() { _ = r.open("127.0.0.1", r.echo1, "x") })
	expect("a rule about addresses", 0, 1, func() { _ = r.open("127.0.0.1", r.echo2, "x") })
	expect("a name with such an address", anyNumber, 1, func() { _ = r.open("tunnel.example", r.echo2, "x") })
	if c, err := r.dialAt(r.in, "ads.example", r.echo1); err == nil {
		if err := ping(c, "x"); err == nil {
			t.Error("a blocked site has opened")
		}
		_ = c.Close()
	}

	// DNS: the question of a service goes where the service goes, by its own profile
	expect("DNS of the service", 0, anyNumber, func() {
		list, err := r.inst.reload.live.dns.Lookup(context.Background(), "claude.ai", adapter.DNSQueryOptions{})
		if err != nil || len(list) != 1 || list[0] != netip.MustParseAddr("198.51.100.1") {
			t.Errorf("claude.ai: %v %v", list, err)
		}
	})
	if got := *asked.Load(); slices.Contains(got, "AAAA claude.ai.") || !slices.Contains(got, "A claude.ai.") {
		t.Errorf("the profile gives only IPv4, asked: %v", got)
	}
	if list, err := r.inst.reload.live.dns.Lookup(context.Background(), "ads.example", adapter.DNSQueryOptions{}); err == nil {
		t.Errorf("a blocked site has the address %v", list)
	}

	// what the window of the program shows
	rule, chain := r.connection(t, "claude.ai")
	if !strings.HasPrefix(rule, `service "claude" (domain:claude.ai)`) || len(chain) != 1 || chain[0] != "b" {
		t.Errorf("claude.ai is shown as %q, %v", rule, chain)
	}
	if _, chain := r.connection(t, "other.example"); len(chain) != 2 || chain[0] != "a" || chain[1] != "main" {
		t.Errorf("other.example is shown with %v", chain)
	}
	if x, err := r.inst.Explain(route.Conn{Network: "tcp", Domain: "claude.ai", Port: 443}); err != nil || x.Route != "b" || x.DNSProfile != "ai" || x.DNSRoute != "b" {
		t.Errorf("explained as %+v, %v", x, err)
	}

	// another server for the service: only its connections are closed
	r.must(r.config3(dns, "a"))
	r.dead(viaB, "the service has moved")
	r.alive(viaA, "nothing has changed for it")
	r.alive(past, "nothing has changed for it")
	expect("the service after the reload", some, 0, func() { viaA = r.open("claude.ai", r.echo1, "x") })

	// a mistake changes nothing
	if err := r.reload(r.config3(dns, "nowhere")); err == nil || !strings.Contains(err.Error(), `there is no server or group "nowhere"`) {
		t.Errorf("a route to nowhere: %v", err)
	}
	r.alive(viaA, "after a config with a mistake")
	expect("after a config with a mistake", some, 0, func() { _ = r.open("claude.ai", r.echo1, "x") })

	// a new rule about a program or a site closes what it concerns
	r.must(r.config3(dns, "a", obj{"name": "new", "domain": "other.example", "route": "b"}))
	r.alive(viaA, "the rule is about another site")
	expect("the new rule", 0, 1, func() { _ = r.open("other.example", r.echo1, "x") })
}

// connection finds an open connection in the API of the core.
func (r *rig) connection(t *testing.T, host string) (rule string, chain []string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/connections", r.api), nil)
	req.Header.Set("Authorization", "Bearer s")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var list struct {
		Connections []struct {
			Metadata struct {
				Host string `json:"host"`
			} `json:"metadata"`
			Chains []string `json:"chains"`
			Rule   string   `json:"rule"`
		} `json:"connections"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	for _, c := range list.Connections {
		if c.Metadata.Host == host { // for UDP to an address there is no name
			return c.Rule, c.Chains
		}
	}
	t.Errorf("%s is not among the connections: %+v", host, list)
	return "", nil
}

// Another format is another set of parts: the program is asked to start the core anew, and meanwhile nothing changes.
func TestFormat3NeedsRestart(t *testing.T) {
	r := newRig(t)
	dns, _ := dnsServer3(t)
	r.start(r.config())
	c := r.open("x.test", r.echo1, "x")
	var restart *RestartError
	if err := r.reload(r.config3(dns, "b")); !errors.As(err, &restart) {
		t.Errorf("from the old format to version 3: %v", err)
	}
	r.alive(c, "nothing has changed")
	if _, chain := r.connection(t, "x.test"); len(chain) != 2 {
		t.Errorf("%v", chain)
	}
}

func TestFormat3Servers(t *testing.T) {
	const key = "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="
	raw := []byte(`{
	  "version": 3, // comments are allowed
	  "servers": [
	    {"id": "nl", "name": "Netherlands", "protocol": "vless", "address": "nl.example.com", "port": 443, "uuid": "` + e2eUUID + `", "flow": "xtls-rprx-vision",
	     "tls": {"sni": "www.example.com", "fingerprint": "chrome", "reality": {"key": "` + key[:43] + `", "short_id": "ab"}}, "unblock": {"profile": "sni-rec"}},
	    {"id": "far", "protocol": "hysteria2", "address": "far.example.com", "port": 443, "password": "p", "tls": {"sni": "far.example.com"}, "via": "nl"},
	    {"id": "rare", "protocol": "trojan", "address": "rare.example.com", "port": 443, "password": "p", "tls": {"fingerprint": "qq"}},
	    {"id": "wg", "endpoint": {"type": "wireguard", "address": ["10.0.0.2/32"], "private_key": "` + key + `", "peers": [{"address": "192.0.2.1", "port": 1, "public_key": "` + key + `", "allowed_ips": ["0.0.0.0/0"]}]}},
	    {"id": "old", "outbound": {"type": "clash", "proxy": {"name": "s", "type": "sudoku", "server": "s.example.com", "port": 1, "key": "k", "http-mask-mode": "stream"}}}
	  ],
	  "groups": [
	    {"id": "main", "type": "select", "members": ["auto", "nl", "wg"], "default": "nl"},
	    {"id": "auto", "type": "urltest", "members": ["nl", "far"], "url": "http://u.example/", "interval": "5m"},
	    {"id": "all", "type": "balance", "members": ["nl", "far"]}
	  ],
	  "services": [{"id": "claude", "route": "all"}, {"id": "ai-all", "route": "far", "dns": "quad9"}],
	  "default": "main"
	}`)
	inst, err := New(Options{Config: raw, Memory: MemoryOptions{Keep: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	got := map[string]string{}
	for _, s := range inst.Engines() {
		got[s.Tag] = s.Type + " " + s.Engine
		if (s.Why != "") != (s.Tag == "rare" || s.Tag == "old") {
			t.Errorf("%s: %q", s.Tag, s.Why)
		}
	}
	want := map[string]string{"nl": "vless uniconnect", "nl/unblock": "unblock uniconnect", "far": "hysteria2 uniconnect", "rare": "trojan uniconnect", "wg": "wireguard sing-box", "old": "clash mihomo"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, expected %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("servers: %v", got)
	}
	x, err := inst.Explain(route.Conn{Network: "tcp", Domain: "chatgpt.com", Port: 443})
	if err != nil || x.Route != "far" || x.DNSProfile != "quad9" || x.DNSRoute != "far" {
		t.Errorf("%+v, %v", x, err)
	}
}

func TestFormat3Mistakes(t *testing.T) {
	const server = `"servers": [{"id": "a", "protocol": "socks", "address": "192.0.2.1", "port": 1}]`
	for want, raw := range map[string]string{
		"version 4 is not known":         `{"version": 4}`,
		`"default" is missing`:           `{"version": 3, ` + server + `}`,
		"unknown field \"rulez\"":        `{"version": 3, "rulez": [], "default": "direct"}`,
		"unknown field \"adress\"":       `{"version": 3, "servers": [{"id": "a", "protocol": "socks", "adress": "x"}], "default": "a"}`,
		`cannot be called "direct"`:      `{"version": 3, "servers": [{"id": "direct", "protocol": "socks", "address": "x", "port": 1}], "default": "a"}`,
		"is there twice":                 `{"version": 3, "servers": [{"id": "a", "protocol": "socks", "address": "x", "port": 1}, {"id": "a", "protocol": "socks", "address": "x", "port": 1}], "default": "a"}`,
		`group g: there is no server`:    `{"version": 3, ` + server + `, "groups": [{"id": "g", "type": "select", "members": ["b"]}], "default": "a"}`,
		`via: there is no server`:        `{"version": 3, "servers": [{"id": "a", "via": "b", "protocol": "socks", "address": "x", "port": 1}], "default": "a"}`,
		`default: there is no server`:    `{"version": 3, ` + server + `, "default": "b"}`,
		`there is no profile "nosuch"`:   `{"version": 3, ` + server + `, "services": [{"id": "claude", "route": "a", "dns": "nosuch"}], "default": "a"}`,
		`rule 1: there is no server`:     `{"version": 3, ` + server + `, "rules": [{"port": 1, "route": "b"}], "default": "a"}`,
		`profile p: there is no server`:  `{"version": 3, ` + server + `, "dns": {"profiles": [{"id": "p", "servers": ["1.1.1.1"], "via": "b"}]}, "default": "a"}`,
		`unknown protocol "nosuch"`:      `{"version": 3, "servers": [{"id": "a", "protocol": "nosuch", "address": "x", "port": 1}], "default": "a"}`,
		`"nosuch" is not in the catalog`: `{"version": 3, ` + server + `, "services": [{"id": "nosuch", "route": "a"}], "default": "a"}`,
	} {
		if err := Check([]byte(raw)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	if err := Check([]byte(`{"version": 3, ` + server + `, "default": "a"}`)); err != nil {
		t.Error(err)
	}
}

// The list of connections has to go on after a reload in the old format too.
func TestConnectionsAfterReload(t *testing.T) {
	r := newRig(t)
	r.start(r.config())
	r.must(r.config(portRule(r.echo2, "b")))
	_ = r.open("x.test", r.echo2, "x")
	if rule, chain := r.connection(t, "x.test"); len(chain) != 1 || chain[0] != "b" || rule == "final" {
		t.Errorf("shown as %q, %v", rule, chain)
	}
}

// A rule about a program: here it is the test itself.
func TestFormat3Program(t *testing.T) {
	r := newRig(t)
	dns, _ := dnsServer3(t)
	self, err := os.Executable()
	if err == nil {
		self, err = filepath.EvalSymlinks(self) // on Windows also C:\RUNNER~1 to its full name, which is what the system tells the core
	}
	if err != nil {
		t.Fatal(err)
	}
	through := func(what string, want *hop, rules ...any) {
		t.Helper()
		cfg := r.config3(dns, "b", rules...)
		if r.inst == nil {
			r.start(cfg)
		} else {
			r.must(cfg)
		}
		other := r.a
		if want == r.a {
			other = r.b
		}
		n, m := want.n.Load(), other.n.Load()
		_ = r.open("program.example", r.echo1, "x")
		if want.n.Load() == n {
			t.Errorf("%s: the connection went elsewhere (%d through the other server); this program is %s", what, other.n.Load()-m, self)
		}
	}
	through("another program", r.a, obj{"app": "another.exe", "route": "b"})
	through("by the name", r.b, obj{"app": strings.ToUpper(filepath.Base(self)), "route": "b"})
	through("by the path", r.b, obj{"path": self, "route": "b"})
	through("by the folder", r.b, obj{"path": filepath.Dir(self) + string(filepath.Separator), "route": "b"})
	through("a certain site is more important", r.a, obj{"path": self, "route": "b"}, obj{"domain": "program.example", "route": "a"})
	if rule, _ := r.connection(t, "program.example"); rule == "" {
		t.Error("no reason is shown")
	}
}

// Lists come from files, in both formats of sing-box.
func TestFormat3Lists(t *testing.T) {
	r := newRig(t)
	dns, _ := dnsServer3(t)
	dir := t.TempDir()
	var list bytes.Buffer
	if err := srs.Write(&list, option.PlainRuleSet{Rules: []option.HeadlessRule{{Type: "default", DefaultOptions: option.DefaultHeadlessRule{
		DomainSuffix: []string{"listed.example"}}}}}, 1); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{"geosite-anthropic.srs": list.Bytes(), "geoip-test.json": []byte(`{"version": 1, "rules": [{"ip_cidr": ["198.51.100.0/24"]}]}`)} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := r.config3(dns, "b")
	cfg["sets"] = dir
	r.start(cfg)
	b := r.b.n.Load()
	_ = r.open("www.listed.example", r.echo1, "x") // the catalog has geosite:anthropic for claude
	if r.b.n.Load() == b {
		t.Error("a site from the list of the service went elsewhere")
	}
	if x, err := r.inst.Explain(route.Conn{Network: "tcp", Domain: "notlisted.example", Port: 443}); err != nil || x.Route != "main" {
		t.Errorf("%+v, %v", x, err)
	}
	cfg = r.config3(dns, "a", obj{"name": "by address", "ip": "geoip:test", "route": "b"}) // everything in the test DNS is there
	cfg["sets"] = dir
	r.must(cfg)
	b = r.b.n.Load()
	_ = r.open("other.example", r.echo1, "x")
	if r.b.n.Load() == b {
		t.Error("an address from the list went elsewhere")
	}
	if rule, _ := r.connection(t, "other.example"); !strings.Contains(rule, "by address") {
		t.Errorf("shown as %q", rule)
	}
}

// UDP and DNS queries of programs: whatever DNS server a program asks, the profile of the service answers.
func TestFormat3UDP(t *testing.T) {
	r := newRig(t)
	dns, asked := dnsServer3(t)
	server := freePort(t)
	startCore(t, obj{"log": obj{"level": "error"}, "inbounds": []any{obj{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": server}}})
	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(b[:n], from)
		}
	}()
	port := echo.LocalAddr().(*net.UDPAddr).Port
	cfg := r.config3(dns, "b", obj{"name": "udp", "ip": "127.0.0.0/8", "port": port, "network": "udp", "route": "c"})
	cfg["servers"] = append(cfg["servers"].([]any), obj{"id": "c", "protocol": "socks", "address": "127.0.0.1", "port": server})
	r.start(cfg)
	if err := udpAsk(r.in, fmt.Sprintf("127.0.0.1:%d", port), []byte("hello"), func(b []byte) bool { // the connection is still open here
		if _, chain := r.connection(t, ""); len(chain) != 1 || chain[0] != "c" {
			t.Errorf("UDP is shown with %v", chain)
		}
		return string(b) == "hello"
	}); err != nil {
		t.Fatal(err)
	}
	ask := func(name string, rcode int, answers int) {
		t.Helper()
		q := (&mdns.Msg{}).SetQuestion(name, mdns.TypeA)
		raw, _ := q.Pack()
		if err := udpAsk(r.in, "198.51.100.53:53", raw, func(b []byte) bool {
			a := &mdns.Msg{}
			if a.Unpack(b) != nil || a.Id != q.Id {
				return false
			}
			if a.Rcode != rcode || len(a.Answer) != answers {
				t.Errorf("%s: %v", name, a)
			}
			return true
		}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	b := r.b.n.Load()
	ask("claude.ai.", mdns.RcodeSuccess, 1)
	if r.b.n.Load() == b || !slices.Contains(*asked.Load(), "A claude.ai.") {
		t.Errorf("the question has not gone with the service: %v", *asked.Load())
	}
	ask("ads.example.", mdns.RcodeNameError, 0)
	if slices.Contains(*asked.Load(), "A ads.example.") {
		t.Error("a server was asked about a blocked site")
	}
}
