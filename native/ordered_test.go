package native

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"

	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// desktop is a config like UniConnect Desktop writes it.
func desktop(rules, dnsRules, more string) string {
	return `{
	"log": {"level": "error", "timestamp": true},
	"dns": {"servers": [
			{"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "path": "/dns-query", "detour": "proxy"},
			{"type": "local", "tag": "dns-local"}, {"type": "local", "tag": "dns-boot"},
			{"type": "hosts", "tag": "dns-hosts", "predefined": {"nas.example": ["192.168.1.5"]}},
			{"type": "tls", "tag": "dns-dot", "server": "8.8.8.8", "tls": {"enabled": true, "server_name": "dns.google"}}],
		"rules": [{"domain": ["nas.example"], "server": "dns-hosts"}` + dnsRules + `], "final": "dns-remote", "strategy": "ipv4_only"},
	"outbounds": [
		{"type": "vless", "tag": "Paris", "server": "paris.example", "server_port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "packet_encoding": "xudp",
			"tls": {"enabled": true, "server_name": "paris.example"}},
		{"type": "hysteria2", "tag": "Oslo", "server": "192.0.2.8", "server_port": 443, "password": "p", "tls": {"enabled": true, "server_name": "oslo.example"}},
		{"type": "selector", "tag": "proxy", "outbounds": ["Paris", "Oslo", "grp-1"], "default": "Paris", "interrupt_exist_connections": true},
		{"type": "urltest", "tag": "grp-1", "outbounds": ["Paris", "Oslo"], "url": "http://cp.cloudflare.com/generate_204", "interval": "1m", "tolerance": 100, "idle_timeout": "30m", "interrupt_exist_connections": true},
		{"type": "balance", "tag": "grp-2", "outbounds": ["Paris", "Oslo"], "url": "http://cp.cloudflare.com/generate_204", "interval": "1m", "idle_timeout": "30m"},
		{"type": "selector", "tag": "rt-set", "outbounds": ["proxy", "direct"], "default": "proxy"},
		{"type": "direct", "tag": "direct"}],
	"route": {"rules": [
			{"action": "sniff", "sniffer": ["dns", "http", "tls"]},
			{"protocol": "dns", "action": "hijack-dns"},
			{"ip_is_private": true, "outbound": "direct"}` + rules + `],
		"final": "proxy", "auto_detect_interface": true, "default_domain_resolver": "dns-local", "find_process": true}` + more + `}`
}

func ordered_(t *testing.T, config string) (*Core, *state) {
	t.Helper()
	c, err := New(Options{Config: []byte(config), Memory: MemoryOptions{Keep: true}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, c.state.Load()
}

func TestOrderedRules(t *testing.T) {
	c, s := ordered_(t, desktop(`,
		{"process_path_regex": ["(?i)(^|[\\\\/])(game\\.exe)$"], "outbound": "direct"},
		{"type": "logical", "mode": "and", "rules": [{"network": "tcp", "ip_cidr": ["203.0.113.0/24"]}, {"protocol": "tls", "invert": true}], "outbound": "Oslo"},
		{"domain_suffix": ["bank.example"], "domain": ["exact.example"], "outbound": "direct"},
		{"domain_keyword": ["casino"], "action": "reject"},
		{"domain_suffix": ["set.example"], "outbound": "rt-set"},
		{"clash_mode": "Routes", "domain_suffix": ["guard.example"], "action": "reject"},
		{"network": "udp", "port": [443], "action": "reject"},
		{"port_range": ["6000:6010"], "outbound": "grp-2"}`, "", ""))
	ip := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	for _, x := range []struct {
		conn route.Conn
		want string
	}{
		{route.Conn{Network: "tcp", Domain: "any.example", IP: ip("198.51.100.1"), Port: 443}, "proxy"},
		{route.Conn{Network: "tcp", IP: ip("192.168.1.7"), Port: 445}, "direct"},
		{route.Conn{Network: "tcp", IP: ip("198.51.100.1"), Port: 443, Path: `C:\Games\Game.exe`}, "direct"},
		{route.Conn{Network: "tcp", IP: ip("198.51.100.1"), Port: 443, Path: `C:\Games\notgame.exe`}, "proxy"},
		{route.Conn{Network: "tcp", IP: ip("203.0.113.9"), Port: 443, Protocol: "tls", Domain: "x.example"}, "proxy"},
		{route.Conn{Network: "tcp", IP: ip("203.0.113.9"), Port: 443}, "Oslo"},
		{route.Conn{Network: "tcp", Domain: "my.bank.example", IP: ip("198.51.100.1"), Port: 443}, "direct"},
		{route.Conn{Network: "tcp", Domain: "notbank.example", IP: ip("198.51.100.1"), Port: 443}, "proxy"},
		{route.Conn{Network: "tcp", Domain: "exact.example", Port: 443}, "direct"},
		{route.Conn{Network: "tcp", Domain: "www.exact.example", Port: 443}, "proxy"},
		{route.Conn{Network: "tcp", Domain: "a-casino.example", Port: 443}, route.Block},
		{route.Conn{Network: "tcp", Domain: "set.example", Port: 443}, "rt-set"},
		{route.Conn{Network: "tcp", Domain: "guard.example", Port: 443}, "proxy"},
		{route.Conn{Network: "udp", IP: ip("198.51.100.1"), Port: 443}, route.Block},
		{route.Conn{Network: "tcp", IP: ip("198.51.100.1"), Port: 6005}, "grp-2"},
	} {
		if got, _ := c.Explain(x.conn); got.Route != x.want {
			t.Errorf("%+v goes to %s, want %s (%s)", x.conn, got.Route, x.want, got)
		}
	}
	c.mode.Store("Routes")
	if got, _ := c.Explain(route.Conn{Network: "tcp", Domain: "guard.example", Port: 443}); got.Route != route.Block {
		t.Errorf("in another mode: %s", got.Route)
	}
	if v := s.policy.decide(t.Context(), s, &asked{Conn: route.Conn{Network: "udp", Protocol: "dns", IP: ip("9.9.9.9"), Port: 5353}}); !v.dns {
		t.Error("a question on another port is not for us")
	}
	if !s.policy.hijacks() {
		t.Error("nobody answers questions")
	}
}

// The program is looked for only if a rule wants to know it, and once.
func TestProgramOnce(t *testing.T) {
	_, s := ordered_(t, strings.Replace(desktop(`, {"domain_suffix": ["first.example"], "outbound": "direct"},
		{"process_name": ["a.exe"], "outbound": "direct"}, {"process_name": ["b.exe"], "outbound": "Oslo"}`, "", ""), `, "find_process": true`, "", 1))
	times := 0
	x := func(domain string) *asked {
		times = 0
		return &asked{Conn: route.Conn{Network: "tcp", Domain: domain, Port: 443}, owner: func() (string, uint32) { times++; return `C:\B.exe`, 7 }}
	}
	if v := s.policy.decide(t.Context(), s, x("first.example")); v.Route != "direct" || times != 0 {
		t.Errorf("%s, looked %d times", v.Route, times)
	}
	if v := s.policy.decide(t.Context(), s, x("x.example")); v.Route != "Oslo" || times != 1 {
		t.Errorf("%s, looked %d times", v.Route, times)
	}
}

func TestOrderedDNS(t *testing.T) {
	c, s := ordered_(t, desktop("", `, {"domain_suffix": ["ads.example"], "action": "predefined", "rcode": "NXDOMAIN"},
		{"domain_suffix": ["ru.example"], "server": "dns-local"}, {"query_type": ["HTTPS"], "action": "reject"}`, ""))
	p := s.policy.(*orderedPolicy)
	for name, want := range map[string]string{"x.ru.example": "system", "any.example": "dns/dns-remote", "nas.example": "dns-hosts"} {
		if r, _ := p.server(&asked{Conn: route.Conn{Domain: name}}, mdns.TypeA); r.to != want {
			t.Errorf("%s: %s, want %s", name, r.to, want)
		}
	}
	ask := func(name string, typ uint16) *mdns.Msg {
		r, err := c.query(t.Context(), name, typ)
		if err != nil {
			t.Fatal(name, err)
		}
		return r
	}
	if r := ask("x.ads.example", mdns.TypeA); r.Rcode != mdns.RcodeNameError {
		t.Error(r)
	}
	if r := ask("nas.example", mdns.TypeA); len(addresses(r)) != 1 || addresses(r)[0].String() != "192.168.1.5" {
		t.Error(r)
	}
	if r := ask("any.example", mdns.TypeHTTPS); r.Rcode != mdns.RcodeRefused {
		t.Error(r)
	}
	if r := ask("any.example", mdns.TypeAAAA); r.Rcode != mdns.RcodeSuccess || len(r.Answer) != 0 { // ipv4_only: nobody is asked
		t.Error(r)
	}
	x, _ := c.Explain(route.Conn{Network: "tcp", Domain: "any.example", Port: 443})
	if x.DNSProfile != "dns/dns-remote" || x.DNSRoute != "proxy" {
		t.Errorf("%+v", x)
	}
}

// What the config does not know is an error, and one that says what.
func TestOrderedMistakes(t *testing.T) {
	for more, want := range map[string]string{
		desktop(`, {"domain": ["x"], "outbound": "nobody"}`, "", ""):                "nobody",
		desktop(`, {"rule_set": ["geosite-x"], "outbound": "direct"}`, "", ""):      "geosite-x",
		desktop(`, {"wifi_ssid": ["x"], "outbound": "direct"}`, "", ""):             "wifi_ssid",
		desktop(`, {"domain": ["x"], "action": "teleport"}`, "", ""):                "teleport",
		desktop("", `, {"domain": ["x"], "server": "dns-none"}`, ""):                "dns-none",
		desktop("", "", `, "inbounds": [{"type": "vmess", "listen": "127.0.0.1"}]`): "vmess",
		desktop("", "", `, "certificate": {}`):                                      "certificate",
	} {
		if err := Check([]byte(more)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want something about %s", err, want)
		}
	}
}

// A server that cannot be used does not take the others with it, unless somebody has chosen it.
func TestServerLeftOut(t *testing.T) {
	config := strings.Replace(desktop("", "", ""), `{"type": "direct", "tag": "direct"}`, `{"type": "direct", "tag": "direct"}, {"type": "tor", "tag": "Onion"}`, 1)
	config = strings.Replace(config, `"outbounds": ["Paris", "Oslo", "grp-1"]`, `"outbounds": ["Paris", "Onion", "Oslo", "grp-1"]`, 1)
	c, s := ordered_(t, config)
	var members []string
	for _, m := range s.nodes["proxy"].group.members {
		members = append(members, m.id)
	}
	if !slices.Equal(members, []string{"Paris", "Oslo", "grp-1"}) {
		t.Error(members)
	}
	why := ""
	for _, e := range c.Engines() {
		if e.Tag == "Onion" {
			why = e.Why
		}
	}
	if why == "" {
		t.Error("nobody says why the server is not there")
	}
	if err := c.Choose("proxy", "Onion"); err == nil {
		t.Error("it was chosen")
	}
	chosen := strings.Replace(config, `"default": "Paris"`, `"default": "Onion"`, 1)
	if err := Check([]byte(chosen)); err == nil || !strings.Contains(err.Error(), "Onion") {
		t.Errorf("another server was taken in silence: %v", err)
	}
}

func TestChoose(t *testing.T) {
	c, s := ordered_(t, desktop("", "", ""))
	if err := c.Choose("proxy", "Oslo"); err != nil {
		t.Fatal(err)
	}
	if s.nodes["proxy"].group.current().id != "Oslo" || s.nodes["rt-set"].settled().id != "Oslo" {
		t.Error("the choice has not changed")
	}
	if got := s.nodes["rt-set"].chain(s.nodes["Oslo"]); !slices.Equal(got, []string{"Oslo", "proxy", "rt-set"}) {
		t.Error(got)
	}
	for _, x := range [][2]string{{"proxy", "nobody"}, {"nobody", "Oslo"}, {"grp-1", "Oslo"}, {"rt-set", "Oslo"}} {
		if err := c.Choose(x[0], x[1]); err == nil {
			t.Errorf("%v was possible", x)
		}
	}
	// the next config says what is right now, whatever was chosen in between
	if err := c.Reload([]byte(desktop("", "", ""))); err != nil {
		t.Fatal(err)
	}
	if id := c.state.Load().nodes["proxy"].group.current().id; id != "Paris" {
		t.Error(id)
	}
}

func TestSetFiles(t *testing.T) {
	file := filepath.Join(t.TempDir(), "voice.json")
	put := func(s string) {
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(`{"version": 3, "rules": [{"ip_cidr": ["203.0.113.0/28"], "domain_suffix": ["voice.example"]}]}`)
	set := `, "rule_set": [{"tag": "voice", "type": "local", "format": "source", "path": ` + quote(file) + `}]}`
	config := strings.Replace(desktop(`, {"rule_set": ["voice"], "outbound": "Oslo"}`, "", ""), `, "find_process": true}`, `, "find_process": true`+set, 1)
	c, _ := ordered_(t, config)
	to := func(ip string) string {
		x, _ := c.Explain(route.Conn{Network: "udp", IP: netip.MustParseAddr(ip), Port: 5000})
		return x.Route
	}
	if to("203.0.113.3") != "Oslo" || to("203.0.113.200") != "proxy" {
		t.Error(to("203.0.113.3"), to("203.0.113.200"))
	}
	put(`{"version": 3, "rules": [{"ip_cidr": ["203.0.113.192/28", "192.0.2.0/24"]}]}`)
	if err := c.Reload([]byte(config)); err != nil {
		t.Fatal(err)
	}
	if to("203.0.113.3") != "proxy" || to("203.0.113.200") != "Oslo" {
		t.Error("the list is the old one")
	}
}

func quote(s string) string { return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"` }

func TestRemoteNames(t *testing.T) {
	x := &asked{Conn: route.Conn{Domain: "site.example", IP: netip.MustParseAddr("198.51.100.1"), Port: 443}}
	if to := x.target(true); to.Host != "site.example" {
		t.Error(to)
	}
	if to := x.target(false); to.IsDomain() {
		t.Error(to)
	}
	x.IP = netip.MustParseAddr("192.168.1.1") // the server has another local network
	if to := x.target(true); to.IsDomain() {
		t.Error(to)
	}
	p := &orderedPolicy{names: true}
	if !p.remote("proxy") || p.remote(route.Direct) {
		t.Error("the direct way has no server to find names")
	}
	_ = context.Background()
}

func TestExcept(t *testing.T) {
	all := netip.MustParsePrefix("0.0.0.0/0")
	out := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("203.0.113.7/32"), netip.MustParsePrefix("fd00::/8")}
	list := except(all, out)
	in := func(s string) bool {
		a := netip.MustParseAddr(s)
		return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	for _, a := range []string{"9.255.255.255", "11.0.0.0", "203.0.113.6", "203.0.113.8", "0.0.0.0", "255.255.255.255"} {
		if !in(a) {
			t.Errorf("%s is not there", a)
		}
	}
	for _, a := range []string{"10.0.0.0", "10.255.255.255", "203.0.113.7"} {
		if in(a) {
			t.Errorf("%s is there", a)
		}
	}
	for i, p := range list {
		for _, q := range list[:i] {
			if p.Overlaps(q) {
				t.Errorf("%s and %s", p, q)
			}
		}
	}
	if got := except(all, nil); len(got) != 1 || got[0] != all {
		t.Error(got)
	}
	if got := except(netip.MustParsePrefix("10.1.0.0/16"), out); len(got) != 0 {
		t.Error(got)
	}
}

// The name of a site is asked where the rule about the program says, also when the program comes through the proxy.
func TestNamesOfPrograms(t *testing.T) {
	_, s := ordered_(t, desktop(`, {"process_name": ["game.exe"], "outbound": "direct"}`, `, {"process_name": ["game.exe"], "server": "dns-hosts"}, {"action": "reject"}`, ""))
	times := 0
	x := func(path string) *asked {
		return &asked{Conn: route.Conn{Network: "tcp", Domain: "any.example", Port: 80}, owner: func() (string, uint32) { times++; return path, 7 }}
	}
	if _, err := s.policy.addresses(t.Context(), s, x(`C:\Game.exe`), "any.example", route.Decision{}); err == nil || times != 1 {
		t.Errorf("the list has no such name, and somebody has found it; looked %d times", times)
	}
	p := s.policy.(*orderedPolicy)
	if !p.dnsApps {
		t.Error("nobody will look for the program")
	}
	if r, _ := p.server(&asked{Conn: route.Conn{Domain: "any.example", Path: `C:\Game.exe`}}, mdns.TypeA); r.to != "dns-hosts" {
		t.Errorf("%+v", r)
	}
	if r, _ := p.server(&asked{Conn: route.Conn{Domain: "any.example"}}, mdns.TypeA); r.action != "reject" {
		t.Errorf("%+v", r)
	}
	_, s = ordered_(t, desktop("", "", ""))
	if s.policy.(*orderedPolicy).dnsApps {
		t.Error("nobody wants to know the program")
	}
}
