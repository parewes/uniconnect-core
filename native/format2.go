package native

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/dns"
	"github.com/parewes/uniconnect-core/v2/uni/importer"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// The config that UniConnect Desktop writes: a list of rules, one after another, with the spelling of sing-box. Only the
// spelling is the same, everything is done by this engine. A field that it does not know is an error: a config never works in
// part without a word.

type config2 struct {
	Schema       string            `json:"$schema"`
	Log          logOptions        `json:"log"`
	DNS          dns2              `json:"dns"`
	Inbounds     []json.RawMessage `json:"inbounds"`
	Outbounds    []json.RawMessage `json:"outbounds"`
	Endpoints    []json.RawMessage `json:"endpoints"`
	Route        route2            `json:"route"`
	Experimental json.RawMessage   `json:"experimental"`
	Adaptive     json.RawMessage   `json:"adaptive"` // of UniConnect, as in version 3
}

type dns2 struct {
	Servers       []dnsServer2 `json:"servers"`
	Rules         []rule2      `json:"rules"`
	Final         string       `json:"final"`
	Strategy      string       `json:"strategy"`
	Independent   bool         `json:"independent_cache"` // it always is
	ReverseLookup bool         `json:"reverse_mapping"`
	Capacity      int          `json:"cache_capacity"`
}

type dnsServer2 struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Server     string `json:"server"`
	ServerPort uint16 `json:"server_port"`
	Path       string `json:"path"`
	TLS        *struct {
		Enabled    bool   `json:"enabled"`
		ServerName string `json:"server_name"`
	} `json:"tls"`
	Detour     string                `json:"detour"`
	Resolver   json.RawMessage       `json:"domain_resolver"`
	Predefined map[string]route.List `json:"predefined"`
	PreferGo   bool                  `json:"prefer_go"` // there is no other way here
}

type route2 struct {
	Rules         []rule2         `json:"rules"`
	Sets          []set2          `json:"rule_set"`
	Final         string          `json:"final"`
	AutoInterface bool            `json:"auto_detect_interface"`
	Resolver      json.RawMessage `json:"default_domain_resolver"`
	FindProcess   bool            `json:"find_process"`
	// RemoteDNS is of UniConnect: servers get the name of a site and find its address themselves.
	RemoteDNS bool `json:"remote_dns"`
}

type set2 struct {
	Type   string `json:"type"`
	Tag    string `json:"tag"`
	Format string `json:"format"`
	Path   string `json:"path"`
}

type rule2 struct {
	Name  string  `json:"name"` // of UniConnect: what the rule is, for people
	Type  string  `json:"type"`
	Mode  string  `json:"mode"`
	Rules []rule2 `json:"rules"`

	Inbound   route.List `json:"inbound"`
	Network   route.List `json:"network"`
	Protocol  route.List `json:"protocol"`
	Port      route.List `json:"port"`
	PortRange route.List `json:"port_range"`
	Domain    route.List `json:"domain"`
	Suffix    route.List `json:"domain_suffix"`
	Keyword   route.List `json:"domain_keyword"`
	Regex     route.List `json:"domain_regex"`
	IP        route.List `json:"ip_cidr"`
	Private   bool       `json:"ip_is_private"`
	Set       route.List `json:"rule_set"`
	Process   route.List `json:"process_name"`
	Path      route.List `json:"process_path"`
	PathRegex route.List `json:"process_path_regex"`
	ClashMode string     `json:"clash_mode"`
	QueryType route.List `json:"query_type"`
	Invert    bool       `json:"invert"`

	Action   string     `json:"action"`
	Outbound string     `json:"outbound"`
	Server   string     `json:"server"`
	Method   string     `json:"method"`
	NoDrop   bool       `json:"no_drop"`
	Rcode    string     `json:"rcode"`
	Sniffer  route.List `json:"sniffer"`
	Timeout  string     `json:"timeout"`
	Strategy string     `json:"strategy"`
}

var strategies = map[string]string{"": dns.Both, "prefer_ipv4": dns.Prefer4, "prefer_ipv6": dns.Prefer6, "ipv4_only": dns.Only4, "ipv6_only": dns.Only6}

func itoa(n int) string { return strconv.Itoa(n) }

// resolverName: "dns-local" or {"server": "dns-local"}.
func resolverName(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct {
		Server string `json:"server"`
	}
	_ = json.Unmarshal(raw, &o)
	return o.Server
}

func parse2(content []byte) (*format, error) {
	var c config2
	if err := strict(content, &c); err != nil {
		return nil, err
	}
	f := &format{Log: c.Log, ordered: &ordered{c: c.Route, d: c.DNS}, blocks: map[string]bool{}, directs: map[string]bool{}, bindInterface: c.Route.AutoInterface}
	if _, ok := logLevels[f.Log.Level]; !ok {
		return nil, fmt.Errorf("log: unknown level %q", f.Log.Level)
	}
	if err := f.experimental(c.Experimental); err != nil {
		return nil, err
	}
	if f.Adaptive = c.Adaptive; !empty(f.Adaptive) && !hasAdaptive {
		return nil, fmt.Errorf("\"adaptive\": %w", &uni.NotHereError{What: "the adaptive module", Where: "UniConnect Core Lite Adaptive and Full"})
	}

	// servers and groups
	r, err := importer.Core(content)
	if err != nil {
		return nil, err
	}
	f.servers, f.Groups, f.left, f.warnings = r.Servers, r.Groups, r.Left, r.Warnings
	for _, raw := range append(slices.Clone(c.Outbounds), c.Endpoints...) {
		var head struct {
			Type  string `json:"type"`
			Tag   string `json:"tag"`
			Bind4 string `json:"inet4_bind_address"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			return nil, err
		}
		switch head.Type {
		case "direct":
			f.directs[head.Tag] = true
		case "block":
			f.blocks[head.Tag] = true
		}
		if head.Bind4 != "" {
			a, err := netip.ParseAddr(head.Bind4)
			if err != nil || !a.Is4() {
				return nil, fmt.Errorf("outbound %s: bad address %q", head.Tag, head.Bind4)
			}
			f.bind4 = a
		}
	}
	f.lenient = true
	for i := range f.servers {
		if f.directs[f.servers[i].Via] {
			f.servers[i].Via = ""
		}
	}
	for i, g := range f.Groups {
		for j, m := range g.Members {
			g.Members[j] = f.known(m)
		}
		f.Groups[i].Default = f.known(g.Default)
	}

	// DNS
	strategy, ok := strategies[c.DNS.Strategy]
	if !ok {
		return nil, fmt.Errorf("dns: unknown strategy %q", c.DNS.Strategy)
	}
	f.ordered.strategy = strategy
	f.ordered.hosts = map[string]map[string][]netip.Addr{}
	f.ordered.profiles = map[string]string{}
	for i, s := range c.DNS.Servers {
		if s.Tag == "" {
			return nil, fmt.Errorf("dns: server %d has no tag", i+1)
		}
		if _, twice := f.ordered.profiles[s.Tag]; twice {
			return nil, fmt.Errorf("dns: the server %q is there twice", s.Tag)
		}
		if err := f.dnsServer(s); err != nil {
			return nil, fmt.Errorf("dns: server %s: %w", s.Tag, err)
		}
	}
	f.DNS.Default, f.DNS.Direct = dns.System, dns.System
	if name := resolverName(c.Route.Resolver); name != "" {
		if f.resolver, ok = f.ordered.profiles[name]; !ok {
			return nil, fmt.Errorf("route: there is no DNS server %q", name)
		}
	}

	for i, raw := range c.Inbounds {
		if err := f.inbound(raw); err != nil {
			return nil, fmt.Errorf("inbound %d: %w", i+1, err)
		}
	}
	return f, nil
}

// known brings the names of the direct way to one.
func (f *format) known(tag string) string {
	if f.directs[tag] {
		return route.Direct
	}
	return tag
}

func (f *format) dnsServer(s dnsServer2) error {
	port := func(usual uint16) string {
		if s.ServerPort != 0 {
			usual = s.ServerPort
		}
		return itoa(int(usual))
	}
	host := strings.Trim(s.Server, "[]")
	ip, err := netip.ParseAddr(host)
	isIP := err == nil
	write := func(h string) string {
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	x := dns.Server{}
	if s.TLS != nil && s.TLS.ServerName != "" && isIP {
		x.IP, host = []string{ip.String()}, s.TLS.ServerName
	}
	switch s.Type {
	case "local", "dhcp":
		f.ordered.profiles[s.Tag] = dns.System
		return nil
	case "hosts":
		names := map[string][]netip.Addr{}
		for name, list := range s.Predefined {
			for _, v := range list {
				a, err := netip.ParseAddr(v)
				if err != nil {
					return fmt.Errorf("%s: %q is not an address", name, v)
				}
				names[route.Host(name)] = append(names[route.Host(name)], a.Unmap())
			}
		}
		f.ordered.hosts[s.Tag] = names
		f.ordered.profiles[s.Tag] = s.Tag
		return nil
	case "udp", "":
		x.URL = "udp://" + write(host) + ":" + port(53)
	case "tcp":
		x.URL = "tcp://" + write(host) + ":" + port(53)
	case "tls":
		x.URL = "tls://" + write(host) + ":" + port(853)
	case "https":
		path := s.Path
		if path == "" {
			path = "/dns-query"
		}
		x.URL = "https://" + write(host) + ":" + port(443) + path
	default:
		return fmt.Errorf("the type %q is not known: local, udp, tcp, tls, https and hosts are", s.Type)
	}
	if host == "" {
		return errors.New("no address")
	}
	via := f.known(s.Detour)
	if via == "" {
		via = route.Direct
	}
	f.DNS.Profiles = append(f.DNS.Profiles, dns.Profile{ID: "dns/" + s.Tag, Servers: []dns.Server{x}, Via: via})
	f.ordered.profiles[s.Tag] = "dns/" + s.Tag
	return nil
}

func (f *format) profile(id string) *dns.Profile {
	for i := range f.DNS.Profiles {
		if f.DNS.Profiles[i].ID == id {
			return &f.DNS.Profiles[i]
		}
	}
	return nil
}

// ordered is what the rules are compiled from when the servers are known.
type ordered struct {
	c        route2
	d        dns2
	strategy string
	hosts    map[string]map[string][]netip.Addr
	profiles map[string]string // tag of a DNS server: profile
}

// ---------- lists in files ----------

type fileSet struct {
	size  int64
	time  time.Time
	set   route.Set
	inUse int // how many configs ago it has been asked for
}

// setFiles remembers the lists between two configs: a list of a hundred thousand names takes a tenth of a second to read.
type setFiles struct {
	mu   sync.Mutex
	open map[string]*fileSet
}

func (s *setFiles) get(path, format string) (route.Set, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if x := s.open[path]; x != nil && x.size == info.Size() && x.time.Equal(info.ModTime()) {
		x.inUse = 0
		return x.set, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var set route.Set
	if format == "source" || format == "" && strings.EqualFold(filepath.Ext(path), ".json") {
		set, err = parseSource(raw)
	} else {
		set, err = parseSRS(raw)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if s.open == nil {
		s.open = map[string]*fileSet{}
	}
	s.open[path] = &fileSet{size: info.Size(), time: info.ModTime(), set: set}
	return set, nil
}

// age forgets the lists that two configs in a row have not used.
func (s *setFiles) age() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for path, x := range s.open {
		if x.inUse++; x.inUse > 2 {
			delete(s.open, path)
		}
	}
}

// ---------- rules ----------

// program is an expression over the path of a program. Its answers are remembered: there are few programs and many connections.
type program struct {
	re   *regexp.Regexp
	seen sync.Map // path: bool
}

func (p *program) match(path string) bool {
	if v, ok := p.seen.Load(path); ok {
		return v.(bool)
	}
	v := p.re.MatchString(path)
	p.seen.Store(path, v)
	return v
}

type compiler struct {
	f     *format
	sets  map[string]route.Set
	alive func(tag string) error
}

func lower(list []string) (out []string) {
	for _, s := range list {
		out = append(out, strings.ToLower(s))
	}
	return
}

func (c *compiler) condition(r *rule2) (out condition, err error) {
	switch r.Type {
	case "", "default":
	case "logical":
		if len(r.Rules) == 0 {
			return out, errors.New("a logical rule without rules")
		}
		for i := range r.Rules {
			if r.Rules[i].Action != "" || r.Rules[i].Outbound != "" || r.Rules[i].Server != "" {
				return out, errors.New("a rule inside of another one has no action")
			}
			sub, err := c.condition(&r.Rules[i])
			if err != nil {
				return out, err
			}
			switch r.Mode {
			case "and":
				out.all = append(out.all, &sub)
			case "or":
				out.any = append(out.any, &sub)
			default:
				return out, fmt.Errorf("the mode is \"and\" or \"or\", not %q", r.Mode)
			}
		}
	default:
		return out, fmt.Errorf("unknown type %q", r.Type)
	}
	out.inbound, out.network, out.protocol, out.mode, out.invert = r.Inbound, r.Network, r.Protocol, r.ClashMode, r.Invert
	out.names, out.paths = lower(r.Process), lower(r.Path)
	for _, n := range r.Network {
		if n != "tcp" && n != "udp" {
			return out, fmt.Errorf("the network is tcp or udp, not %q", n)
		}
	}
	for _, s := range r.PathRegex {
		re, err := regexp.Compile(s)
		if err != nil {
			return out, err
		}
		out.patterns = append(out.patterns, &program{re: re})
	}
	for _, s := range append(slices.Clone(r.Port), r.PortRange...) {
		from, to, two := strings.Cut(strings.ReplaceAll(s, ":", "-"), "-")
		if !two {
			to = from
		}
		if from == "" {
			from = "0"
		}
		if to == "" {
			to = "65535"
		}
		a, err1 := strconv.ParseUint(from, 10, 16)
		b, err2 := strconv.ParseUint(to, 10, 16)
		if errors.Join(err1, err2) != nil || a > b {
			return out, fmt.Errorf("bad port %q", s)
		}
		out.ports = append(out.ports, [2]uint16{uint16(a), uint16(b)})
	}
	for _, s := range r.QueryType {
		if n, err := strconv.ParseUint(s, 10, 16); err == nil {
			out.types = append(out.types, uint16(n))
		} else if t, ok := mdns.StringToType[strings.ToUpper(s)]; ok {
			out.types = append(out.types, t)
		} else {
			return out, fmt.Errorf("unknown type of a question %q", s)
		}
	}
	m := &route.Matcher{}
	add := func(kind string, list []string) error {
		for _, s := range list {
			e := kind + s
			if kind == "domain:" {
				if below, dot := strings.CutPrefix(s, "."); dot {
					e = "*." + below
				}
			}
			if err := m.Add(e, nil); err != nil {
				return err
			}
		}
		return nil
	}
	if err = errors.Join(add("full:", r.Domain), add("domain:", r.Suffix), add("keyword:", r.Keyword), add("regexp:", r.Regex), add("", r.IP)); err != nil {
		return out, err
	}
	if r.Private {
		_ = m.Add("geoip:private", nil)
	}
	for _, tag := range r.Set {
		s := c.sets[tag]
		if s == nil {
			return out, fmt.Errorf("there is no list %q", tag)
		}
		m.AddSet(tag, s)
	}
	if !m.Empty() {
		out.to = m
	}
	return out, nil
}

var sniffers = []string{"dns", "http", "tls", "quic", "stun", "bittorrent", "dtls", "ssh", "rdp", "ntp"}

func (c *compiler) rule(r *rule2) (s step, err error) {
	if s.condition, err = c.condition(r); err != nil {
		return
	}
	s.title = r.Name
	action := r.Action
	if action == "" {
		action = "route"
	}
	switch action {
	case "route":
		if r.Outbound == "" {
			return s, errors.New("no outbound")
		}
		if c.f.blocks[r.Outbound] {
			s.action = "reject"
			return
		}
		s.action, s.to = "route", c.f.known(r.Outbound)
		return s, c.alive(s.to)
	case "reject":
		s.action = "reject"
		switch r.Method {
		case "", "default", "reply":
		case "drop":
			s.action = "drop"
		default:
			return s, fmt.Errorf("unknown method %q", r.Method)
		}
	case "hijack-dns":
		s.action = "hijack"
	case "sniff":
		s.action = "sniff"
		for _, x := range r.Sniffer {
			if !slices.Contains(sniffers, x) {
				return s, fmt.Errorf("unknown sniffer %q", x)
			}
		}
		s.sniffers = r.Sniffer
	case "resolve":
		var ok bool
		s.action = "resolve"
		if s.strategy, ok = strategies[r.Strategy]; !ok {
			return s, fmt.Errorf("unknown strategy %q", r.Strategy)
		}
	default:
		return s, fmt.Errorf("unknown action %q", action)
	}
	return
}

func (c *compiler) dnsRule(r *rule2) (s step, err error) {
	if s.condition, err = c.condition(r); err != nil {
		return
	}
	s.title = r.Name
	switch r.Action {
	case "", "route":
		profile, ok := c.f.ordered.profiles[r.Server]
		if !ok {
			return s, fmt.Errorf("there is no DNS server %q", r.Server)
		}
		s.action, s.to = "route", profile
	case "reject":
		s.action = "reject"
	case "predefined":
		code, ok := mdns.StringToRcode[strings.ToUpper(r.Rcode)]
		if r.Rcode == "" {
			code, ok = mdns.RcodeSuccess, true
		}
		if !ok {
			return s, fmt.Errorf("unknown rcode %q", r.Rcode)
		}
		s.action, s.rcode = "rcode", code
	default:
		return s, fmt.Errorf("unknown action %q", r.Action)
	}
	return
}

// compile makes the rules of a config whose servers have been built. alive says why something cannot be used.
func (o *ordered) compile(f *format, files *setFiles, alive func(tag string) error, mode func() string) (*orderedPolicy, error) {
	p := &orderedPolicy{hosts: o.hosts, mode: mode, names: o.c.RemoteDNS, find: o.c.FindProcess, strategy: o.strategy}
	c := &compiler{f: f, sets: map[string]route.Set{}, alive: alive}
	for _, s := range o.c.Sets {
		if s.Type != "" && s.Type != "local" {
			return nil, fmt.Errorf("list %s: the type %q is not known, only local is: the program around the core downloads them", s.Tag, s.Type)
		}
		set, err := files.get(s.Path, s.Format)
		if err != nil {
			return nil, fmt.Errorf("list %s: %w", s.Tag, err)
		}
		c.sets[s.Tag] = set
	}
	files.age()
	for i := range o.c.Rules {
		r, err := c.rule(&o.c.Rules[i])
		if err != nil {
			return nil, fmt.Errorf("route: rule %d: %w", i+1, err)
		}
		if r.title == "" {
			r.title = "rule " + itoa(i+1)
		}
		p.hijack = p.hijack || r.action == "hijack"
		p.rules = append(p.rules, r)
	}
	switch {
	case f.blocks[o.c.Final]:
		p.final = route.Block
	case o.c.Final != "":
		p.final = f.known(o.c.Final)
		if err := alive(p.final); err != nil {
			return nil, fmt.Errorf("route: final: %w", err)
		}
	default:
		p.final = route.Direct
	}
	for i := range o.d.Rules {
		r, err := c.dnsRule(&o.d.Rules[i])
		if err != nil {
			return nil, fmt.Errorf("dns: rule %d: %w", i+1, err)
		}
		p.dns = append(p.dns, r)
		p.dnsApps = p.dnsApps || r.needsProgram()
	}
	p.dnsFinal = dns.System
	if o.d.Final != "" {
		var ok bool
		if p.dnsFinal, ok = o.profiles[o.d.Final]; !ok {
			return nil, fmt.Errorf("dns: there is no server %q", o.d.Final)
		}
	} else if len(o.d.Servers) > 0 {
		p.dnsFinal = o.profiles[o.d.Servers[0].Tag]
	}
	return p, nil
}
