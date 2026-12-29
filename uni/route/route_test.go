package route

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func compile(t *testing.T, cfg string, sets Sets) *Table {
	t.Helper()
	var c Config
	if err := json.Unmarshal([]byte(cfg), &c); err != nil {
		t.Fatal(err)
	}
	table, _, err := New(c, NewCatalog(Builtin()), sets, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	return table
}

func addr(s string) netip.Addr {
	if s == "" {
		return netip.Addr{}
	}
	return netip.MustParseAddr(s)
}

const (
	chrome = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	claude = `C:\Users\u\AppData\Local\AnthropicClaude\app-1.0\Claude.exe`
	game   = `D:\Games\Quake\quake.exe`
)

func TestOrder(t *testing.T) {
	table := compile(t, `{
	  "default": "main",
	  "services": [
	    {"id": "google", "route": "g"},
	    {"id": "ai-all", "route": "ai", "dns": "ai-dns"},
	    {"id": "claude", "route": "nl", "dns": "nl-dns"},
	    {"id": "work", "match": ["corp.example", "203.0.113.0/24"], "apps": ["work.exe"], "route": "office"}
	  ],
	  "rules": [
	    {"name": "ports", "port": ["6881-6889", 51413], "route": "direct"},
	    {"name": "torrents", "protocol": "bittorrent", "route": "block"},
	    {"name": "browser", "app": "chrome.exe", "route": "direct"},
	    {"name": "games", "path": "D:\\Games\\", "route": "direct"},
	    {"name": "quake", "app": "quake.exe", "route": "fast"},
	    {"name": "console", "domain": "console.anthropic.com", "route": "us"},
	    {"name": "wide", "domain": "example.com", "route": "one"},
	    {"name": "narrow", "domain": "shop.example.com", "route": "two"},
	    {"name": "exact", "domain": "full:www.shop.example.com", "route": "three"},
	    {"name": "below", "domain": "*.only.example.net", "route": "four"},
	    {"name": "browser there", "domain": "example.com", "app": "chrome.exe", "route": "five"},
	    {"name": "net", "ip": "198.51.100.0/24", "route": "six"},
	    {"name": "host", "ip": "198.51.100.7", "route": "seven"},
	    {"name": "steam udp", "service": "steam", "network": "udp", "route": "direct"},
	    {"name": "first", "domain": "same.example", "route": "a"},
	    {"name": "second", "domain": "same.example", "route": "b"},
	    {"name": "urgent", "app": "quake.exe", "domain": "urgent.example", "route": "block", "priority": 10},
	    {"name": "last resort", "domain": "rare.example", "route": "slow", "priority": -1}
	  ]
	}`, nil)
	for _, c := range []struct {
		conn        Conn
		route, rule string
		level, dns  string
	}{
		{Conn{Domain: "unknown.example"}, "main", "", LevelDefault, ""},
		{Conn{Domain: "claude.ai"}, "nl", "claude", LevelService, "nl-dns"},                                       // its own choice is more important than "all neural networks"
		{Conn{Domain: "api.openai.com"}, "ai", "ai-all", LevelService, "ai-dns"},                                  //
		{Conn{Domain: "gemini.google.com"}, "ai", "ai-all", LevelService, "ai-dns"},                               // a longer domain than google.com
		{Conn{Domain: "CLAUDE.ai."}, "nl", "claude", LevelService, "nl-dns"},                                      // any spelling
		{Conn{Domain: "claude.ai", Path: chrome}, "direct", "browser", LevelApp, ""},                              // a program is more important than a service
		{Conn{Domain: "console.anthropic.com", Path: chrome}, "us", "console", LevelAddress, ""},                  // a certain site is more important than a program
		{Conn{Domain: "unknown.example", Path: claude}, "nl", "claude", LevelService, "nl-dns"},                   // the program of a service, wherever it goes
		{Conn{Domain: "www.googleapis.com", Path: claude}, "nl", "claude", LevelService, "nl-dns"},                // even to another service
		{Conn{IP: addr("203.0.113.9")}, "office", "work", LevelService, ""},                                       //
		{Conn{Path: "/usr/bin/work"}, "office", "work", LevelService, ""},                                         // the same program without .exe
		{Conn{Domain: "www.example.com"}, "one", "wide", LevelAddress, ""},                                        //
		{Conn{Domain: "a.shop.example.com"}, "two", "narrow", LevelAddress, ""},                                   //
		{Conn{Domain: "www.shop.example.com"}, "three", "exact", LevelAddress, ""},                                //
		{Conn{Domain: "notexample.com"}, "main", "", LevelDefault, ""},                                            // not a part of the word
		{Conn{Domain: "only.example.net"}, "main", "", LevelDefault, ""},                                          //
		{Conn{Domain: "x.only.example.net"}, "four", "below", LevelAddress, ""},                                   //
		{Conn{Domain: "example.com", Path: chrome}, "five", "browser there", LevelAddress, ""},                    // more conditions
		{Conn{IP: addr("198.51.100.8")}, "six", "net", LevelAddress, ""},                                          //
		{Conn{IP: addr("198.51.100.7")}, "seven", "host", LevelAddress, ""},                                       //
		{Conn{IP: addr("::ffff:198.51.100.7")}, "seven", "host", LevelAddress, ""},                                //
		{Conn{Domain: "example.com", IP: addr("198.51.100.7")}, "one", "wide", LevelAddress, ""},                  // the name says more than the address
		{Conn{Domain: "x.example", Resolved: []netip.Addr{addr("198.51.100.8")}}, "six", "net", LevelAddress, ""}, //
		{Conn{Path: game}, "direct", "games", LevelApp, ""},                                                       // a folder says more than a name
		{Conn{Path: `C:\Other\Quake.exe`}, "fast", "quake", LevelApp, ""},                                         //
		{Conn{Port: 6885}, "direct", "ports", LevelGeneral, ""},                                                   //
		{Conn{Port: 6890}, "main", "", LevelDefault, ""},                                                          //
		{Conn{Port: 6885, Protocol: "bittorrent"}, "direct", "ports", LevelGeneral, ""},                           // equal: the first one
		{Conn{Domain: "claude.ai", Port: 6885}, "nl", "claude", LevelService, "nl-dns"},                           //
		{Conn{Domain: "store.steampowered.com", Network: "udp"}, "direct", "steam udp", LevelService, ""},         //
		{Conn{Domain: "store.steampowered.com", Network: "tcp"}, "main", "", LevelDefault, ""},                    // steam has no route of its own
		{Conn{Domain: "same.example"}, "a", "first", LevelAddress, ""},                                            //
		{Conn{Domain: "urgent.example", Path: game}, "block", "urgent", LevelPriority, ""},                        //
		{Conn{Domain: "rare.example"}, "slow", "last resort", LevelPriority, ""},                                  // still better than the default
		{Conn{Domain: "rare.example", Path: chrome}, "direct", "browser", LevelApp, ""},                           //
		{Conn{IP: addr("192.0.2.1"), Domain: "nas.example"}, "main", "", LevelDefault, ""},                        //
		{Conn{IP: addr("10.1.1.1"), Domain: "www.example.com", Path: chrome}, "direct", "", LevelLAN, ""},         // the local network stays local
		{Conn{Resolved: []netip.Addr{addr("10.1.1.1")}, Domain: "nas.example"}, "direct", "", LevelLAN, ""},       //
		{Conn{IP: addr("127.0.0.1")}, "direct", "", LevelLAN, ""},                                                 //
		{Conn{IP: addr("fe80::1")}, "direct", "", LevelLAN, ""},                                                   //
	} {
		d := table.Decide(c.conn)
		if d.Route != c.route || d.Rule != c.rule || d.Level != c.level || d.DNS != c.dns {
			t.Errorf("%+v\n goes to %s: %s, dns %q\n expected %s: %s %q, dns %q", c.conn, d.Route, d, d.DNS, c.route, c.level, c.rule, c.dns)
		}
		if e := table.Explain(c.conn); e.Route != d.Route || e.String() != d.String() {
			t.Errorf("%+v is explained in another way than it is decided: %s, %s", c.conn, e, d)
		}
	}
}

// A rule about addresses, or one with a priority, may send the local network elsewhere.
func TestLocalNetwork(t *testing.T) {
	table := compile(t, `{"default": "main", "rules": [
	  {"ip": "10.8.0.0/16", "route": "office"}, {"domain": "intranet.example", "route": "office"}, {"app": "backup.exe", "route": "office", "priority": 1}]}`, nil)
	for ip, want := range map[string]string{"10.8.1.1": "office", "10.9.1.1": Direct} {
		if d := table.Decide(Conn{IP: addr(ip)}); d.Route != want {
			t.Errorf("%s goes to %s: %s", ip, d.Route, d)
		}
	}
	if d := table.Decide(Conn{IP: addr("10.9.1.1"), Domain: "intranet.example"}); d.Route != Direct {
		t.Errorf("a name in the local network goes to %s: %s", d.Route, d)
	}
	if d := table.Decide(Conn{IP: addr("10.9.1.1"), Path: "/backup.exe"}); d.Route != "office" {
		t.Errorf("a rule with a priority: %s: %s", d.Route, d)
	}
	if d := compile(t, `{"default": "main", "lan": "office"}`, nil).Decide(Conn{IP: addr("10.9.1.1")}); d.Route != "office" {
		t.Errorf("lan is set, but the route is %s", d.Route)
	}
}

func TestNeedsAddress(t *testing.T) {
	table := compile(t, `{"default": "main", "services": [{"id": "claude", "match": "192.0.2.0/24", "route": "nl"}], "rules": [{"domain": "a.example", "route": "x"}]}`, nil)
	for domain, want := range map[string]bool{"unknown.example": true, "claude.ai": false, "a.example": false} {
		c := Conn{Domain: domain}
		if got := table.NeedsAddress(c, table.Decide(c)); got != want {
			t.Errorf("%s: %v", domain, got)
		}
	}
	c := Conn{Domain: "unknown.example"}
	if table = compile(t, `{"default": "main", "rules": [{"domain": "a.example", "route": "x"}]}`, nil); table.NeedsAddress(c, table.Decide(c)) {
		t.Error("no rule is about addresses")
	}
}

type fakeSet struct {
	domain string
	net    string
}

func (s fakeSet) Match(d string, ip netip.Addr) bool {
	if ip.IsValid() {
		return s.net != "" && netip.MustParsePrefix(s.net).Contains(ip)
	}
	return s.domain != "" && strings.HasSuffix(d, s.domain)
}

func TestSets(t *testing.T) {
	sets := func(name string) (Set, error) {
		switch name {
		case "geosite:anthropic":
			return fakeSet{domain: "claude-list.example"}, nil
		case "geoip:ru":
			return fakeSet{net: "192.0.2.0/24"}, nil
		}
		return nil, ErrNoSet
	}
	var c Config
	_ = json.Unmarshal([]byte(`{"default": "main", "services": [{"id": "claude", "route": "nl"}, {"id": "openai", "route": "us"}],
	  "rules": [{"name": "ru", "ip": "geoip:RU", "route": "direct"}, {"name": "site", "domain": "x.claude-list.example", "route": "y"}]}`), &c)
	table, warnings, err := New(c, NewCatalog(Builtin()), sets, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		c    Conn
		want string
	}{
		{Conn{Domain: "www.claude-list.example"}, "nl"},
		{Conn{Domain: "x.claude-list.example"}, "y"}, // an entry of the config says more than a list
		{Conn{IP: addr("192.0.2.5")}, "direct"},
		{Conn{IP: addr("192.0.3.5")}, "main"},
		{Conn{Domain: "chatgpt.com"}, "us"}, // works without its list
	} {
		if d := table.Decide(x.c); d.Route != x.want {
			t.Errorf("%+v goes to %s: %s", x.c, d.Route, d)
		}
	}
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "service openai: geosite:openai") {
		t.Errorf("nothing said about the missing lists: %q", warnings)
	}
}

// Whatever else is on, an address of a neural network goes with the neural networks, and with its own service if that is on.
func TestNeuralNetworks(t *testing.T) {
	var all, together Config
	all.Default, together.Default = "main", "main"
	for _, k := range Builtin() {
		if k.ID != "ai-all" {
			all.Services = append(all.Services, Service{ID: k.ID, Route: k.ID})
		}
		if k.Group != "ai" || k.ID == "ai-all" {
			together.Services = append(together.Services, Service{ID: k.ID, Route: k.ID})
		}
	}
	known := func(string) bool { return true }
	group := map[string]string{}
	for _, k := range Builtin() {
		group[k.ID] = k.Group
	}
	a, _, err := New(all, NewCatalog(Builtin()), nil, known)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := New(together, NewCatalog(Builtin()), nil, known)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, k := range Builtin() {
		if k.Group != "ai" || k.ID == "ai-all" {
			continue
		}
		for _, e := range k.Match {
			kind, name, ok := strings.Cut(e, ":")
			if !ok || kind != "domain" && kind != "full" {
				continue
			}
			n++
			c := Conn{Domain: name, Network: "tcp", Port: 443}
			if d := a.Decide(c); group[d.Route] != "ai" {
				t.Errorf("%s of %s goes to %s: %s", e, k.ID, d.Route, d)
			}
			if d := b.Decide(c); d.Route != "ai-all" {
				t.Errorf("%s of %s with all neural networks together goes to %s: %s", e, k.ID, d.Route, d)
			}
		}
	}
	if n < 30 {
		t.Fatalf("only %d addresses were checked", n)
	}
	for domain, want := range map[string]string{"claude.ai": "claude", "chatgpt.com": "openai", "gemini.google.com": "gemini", "copilot.microsoft.com": "copilot"} {
		if d := a.Decide(Conn{Domain: domain}); d.Route != want {
			t.Errorf("%s goes to %s: %s", domain, d.Route, d)
		}
	}
}

func TestExplain(t *testing.T) {
	table := compile(t, `{"default": "main", "services": [{"id": "claude", "route": "nl"}], "rules": [{"name": "browser", "app": "chrome.exe", "route": "direct"}, {"name": "web", "port": 443, "route": "x"}]}`, nil)
	d := table.Explain(Conn{Domain: "claude.ai", Path: chrome, Port: 443})
	if d.Route != "direct" || d.String() != `app "browser" (chrome.exe)` {
		t.Errorf("%s: %s", d.Route, d)
	}
	want := []string{`service "claude" (domain:claude.ai) → nl`, `general "web" (port 443) → x`, "default → main"}
	if strings.Join(d.Passed, "\n") != strings.Join(want, "\n") {
		t.Errorf("passed: %q", d.Passed)
	}
}

func TestMistakes(t *testing.T) {
	for name, c := range map[string]string{
		"there is no server":  `{"default": "nowhere"}`,
		"no conditions":       `{"default": "direct", "rules": [{"route": "direct"}]}`,
		"rule 1: there is no": `{"default": "direct", "rules": [{"port": 1, "route": "nowhere"}]}`,
		"bad port":            `{"default": "direct", "rules": [{"port": "99999", "route": "direct"}]}`,
		"not in the catalog":  `{"default": "direct", "services": [{"id": "nosuch", "route": "direct"}]}`,
		"is there twice":      `{"default": "direct", "services": [{"id": "claude"}, {"id": "claude"}]}`,
		"not a domain name":   `{"default": "direct", "rules": [{"domain": "a.example/path", "route": "direct"}]}`,
		"unknown kind":        `{"default": "direct", "rules": [{"domain": "site:a.example", "route": "direct"}]}`,
		"tcp or udp":          `{"default": "direct", "rules": [{"network": "sctp", "route": "direct"}]}`,
		"missing closing":     `{"default": "direct", "rules": [{"domain": "regexp:(", "route": "direct"}]}`,
	} {
		var cfg Config
		if err := json.Unmarshal([]byte(c), &cfg); err != nil {
			t.Fatal(err)
		}
		if _, _, err := New(cfg, NewCatalog(Builtin()), nil, func(string) bool { return false }); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func BenchmarkDecide(b *testing.B) {
	cfg := Config{Default: "main"}
	for _, k := range Builtin() {
		cfg.Services = append(cfg.Services, Service{ID: k.ID, Route: k.ID})
	}
	table, _, err := New(cfg, NewCatalog(Builtin()), nil, func(string) bool { return true })
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		table.Decide(Conn{Domain: "a.long.unknown.name.example.com", IP: netip.AddrFrom4([4]byte{198, 51, 100, 7}), Port: 443, Path: chrome})
	}
}

// A computer behind a router has its own way, and a rule about a site is still more important.
func TestSource(t *testing.T) {
	table, _, err := New(Config{Default: "a", Rules: []Rule{
		{Name: "tv", Source: List{"192.168.1.50", "fd00::50"}, Route: "b"},
		{Name: "guests", Source: List{"192.168.9.0/24"}, Route: Block},
		{Name: "bank", Domain: List{"bank.example"}, Route: Direct},
	}}, nil, nil, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct{ from, domain, route string }{
		{"192.168.1.50", "x.example", "b"}, {"::ffff:192.168.1.50", "x.example", "b"}, {"fd00::50", "x.example", "b"}, {"192.168.1.51", "x.example", "a"},
		{"192.168.9.7", "x.example", Block}, {"192.168.1.50", "www.bank.example", Direct},
	} {
		if d := table.Decide(Conn{Network: "tcp", Domain: x.domain, Port: 443, Source: netip.MustParseAddr(x.from)}); d.Route != x.route {
			t.Errorf("%+v: %+v", x, d)
		}
	}
	if d := table.Decide(Conn{Network: "tcp", Domain: "x.example", Port: 443}); d.Route != "a" {
		t.Errorf("nobody knows who it is: %+v", d)
	}
	if _, _, err := New(Config{Default: "a", Rules: []Rule{{Source: List{"tv"}, Route: "a"}}}, nil, nil, func(string) bool { return true }); err == nil {
		t.Error("a bad source is taken")
	}
}
