package native

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/config"
	"github.com/parewes/uniconnect-core/v2/uni/dns"
	"github.com/parewes/uniconnect-core/v2/uni/importer"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// format is a config that has been read. It is written in one of two ways: version 3, see docs/FORMAT3.md, or the rules of
// UniConnect Desktop, see format2.go. What this build of the core cannot do is an error that says so: a config never works in
// part without a word.
type format struct {
	Version int               `json:"version"`
	Servers []json.RawMessage `json:"servers"`
	Groups  []config.Group    `json:"groups"`
	DNS     dns.Config        `json:"dns"`
	route.Config
	Sets    string `json:"sets"`    // the folder with lists (geosite-*.srs, geoip-*.srs)
	Catalog string `json:"catalog"` // a file with a newer catalog of services
	// RemoteDNS are the servers and groups that get the name of a site and find its address themselves; "*": all of them.
	RemoteDNS route.List `json:"remote_dns"`

	Inbounds     []json.RawMessage `json:"inbounds"`
	Log          logOptions        `json:"log"`
	Adaptive     json.RawMessage   `json:"adaptive"`
	Experimental json.RawMessage   `json:"experimental"`

	servers  []config.Server
	tun      *tunOptions
	dnsIn    []dnsOptions
	proxies  []proxyOptions
	api      *apiOptions
	warnings []string

	// bindInterface: our own connections go out through the network card and not into a tunnel, ours or of another core.
	bindInterface bool
	bind4         netip.Addr // of our own connections, if the program around wants a certain one

	// only of the rules of Desktop
	ordered         *ordered
	blocks, directs map[string]bool
	lenient         bool             // a server that cannot be used does not make the whole config wrong
	left            map[string]error // such servers
	resolver        string           // the DNS profile for the names of the servers; empty: the system
}

type logOptions struct {
	Level     string `json:"level"`
	Disabled  bool   `json:"disabled"`
	Timestamp bool   `json:"timestamp"`
	Output    string `json:"output"` // a file; empty: stderr
}

// tunOptions are those of sing-box that have a meaning here.
type tunOptions struct {
	Type          string     `json:"type"`
	Tag           string     `json:"tag"`
	InterfaceName string     `json:"interface_name"`
	MTU           int        `json:"mtu"`
	Address       route.List `json:"address"`
	// AutoRoute sends everything into the tunnel but Exclude. Without it the routes belong to somebody else: to a firmware.
	AutoRoute bool `json:"auto_route"`
	// StrictRoute lets nobody ask DNS past the tunnel, and lets no IPv6 out if the tunnel has none.
	StrictRoute bool       `json:"strict_route"`
	Stack       string     `json:"stack"` // there is one, all names of others mean it
	Exclude     route.List `json:"route_exclude_address"`

	prefixes, exclude []netip.Prefix
}

// dnsOptions: the inbound "direct" of sing-box, which is where the DNS server of a router sends its questions.
type dnsOptions struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Listen     string `json:"listen"`
	ListenPort uint16 `json:"listen_port"`

	at netip.AddrPort
}

// proxyOptions: socks, http, or mixed: both on one port.
type proxyOptions struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Listen     string `json:"listen"`
	ListenPort uint16 `json:"listen_port"`
	Users      []struct {
		Username string `json:"username"`
		Password string `json:"password"`
	} `json:"users"`

	at netip.AddrPort
}

// apiOptions is where the program around the core asks it, see api.go.
type apiOptions struct {
	Listen string `json:"external_controller"`
	Secret string `json:"secret"`
	UI     string `json:"external_ui"`
	Mode   string `json:"default_mode"`
}

const notKnown = "is not known to UniConnect Core"

func strict(raw []byte, to any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(to)
}

func empty(raw json.RawMessage) bool {
	s := strings.Join(strings.Fields(string(raw)), "")
	return s == "" || s == "null" || s == "{}"
}

// plain takes comments out of JSON: //, /* */ and #.
func plain(in []byte) []byte {
	out := make([]byte, 0, len(in))
	quoted := false
	for i := 0; i < len(in); i++ {
		c := in[i]
		next := byte(0)
		if i+1 < len(in) {
			next = in[i+1]
		}
		switch {
		case quoted:
			out = append(out, c)
			if c == '\\' && i+1 < len(in) {
				i++
				out = append(out, next)
			} else if c == '"' {
				quoted = false
			}
		case c == '"':
			quoted = true
			out = append(out, c)
		case c == '#', c == '/' && next == '/':
			for i+1 < len(in) && in[i+1] != '\n' {
				i++
			}
		case c == '/' && next == '*':
			end := bytes.Index(in[i+2:], []byte("*/"))
			if end < 0 {
				return out
			}
			i += end + 3
			out = append(out, ' ')
		default:
			out = append(out, c)
		}
	}
	return out
}

func parse(content []byte) (*format, error) {
	content = plain(content)
	var v struct {
		Version any `json:"version"`
	}
	if err := json.Unmarshal(content, &v); err != nil {
		return nil, err
	}
	switch v.Version {
	case float64(3):
	case nil:
		return parse2(content)
	default:
		return nil, fmt.Errorf("version %v is not known, only 3 is", v.Version)
	}
	f := &format{}
	if err := strict(content, f); err != nil {
		return nil, err
	}
	if !empty(f.Adaptive) && !hasAdaptive {
		return nil, fmt.Errorf("\"adaptive\": %w", &uni.NotHereError{What: "the adaptive module", Where: "UniConnect Core Lite Adaptive and Full"})
	}
	if err := f.experimental(f.Experimental); err != nil {
		return nil, err
	}
	if _, ok := logLevels[f.Log.Level]; !ok {
		return nil, fmt.Errorf("log: unknown level %q", f.Log.Level)
	}
	if f.Default == "" {
		return nil, errors.New(`"default" is missing: the server, the group or "direct" for everything without a rule`)
	}
	if err := f.names(); err != nil {
		return nil, err
	}
	for i, raw := range f.Inbounds {
		if err := f.inbound(raw); err != nil {
			return nil, fmt.Errorf("inbound %d: %w", i+1, err)
		}
	}
	return f, nil
}

// names reads the servers and checks what servers and groups say about each other.
func (f *format) names() error {
	seen := map[string]bool{}
	take := func(what, id string) error {
		switch {
		case id == "":
			return fmt.Errorf("a %s without an id", what)
		case slices.Contains([]string{route.Direct, route.Block, "policy", "system"}, id):
			return fmt.Errorf("a %s cannot be called %q", what, id)
		case seen[id]:
			return fmt.Errorf("the id %q is there twice", id)
		}
		seen[id] = true
		return nil
	}
	for _, raw := range f.Servers {
		var head struct {
			ID       string          `json:"id"`
			Outbound json.RawMessage `json:"outbound"`
			Endpoint json.RawMessage `json:"endpoint"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			return err
		}
		if err := take("server", head.ID); err != nil {
			return err
		}
		if head.Outbound != nil || head.Endpoint != nil { // written like in the config of Desktop
			s, err := oldServer(head.ID, head.Outbound, head.Endpoint)
			if err != nil {
				return fmt.Errorf("server %s: %w", head.ID, err)
			}
			f.servers = append(f.servers, s)
			continue
		}
		var s config.Server
		if err := strict(raw, &s); err != nil {
			return fmt.Errorf("server %s: %w", head.ID, err)
		}
		f.servers = append(f.servers, s)
	}
	for _, g := range f.Groups {
		if err := take("group", g.ID); err != nil {
			return err
		}
	}
	for _, s := range f.servers {
		if s.Via != "" && !seen[s.Via] {
			return fmt.Errorf("server %s: via: there is no server or group %q", s.ID, s.Via)
		}
	}
	for _, g := range f.Groups {
		if len(g.Members) == 0 {
			return fmt.Errorf("group %s is empty", g.ID)
		}
		for i, m := range g.Members {
			if !seen[m] && m != route.Direct {
				return fmt.Errorf("group %s: there is no server or group %q", g.ID, m)
			}
			if slices.Contains(g.Members[:i], m) {
				return fmt.Errorf("group %s: %q is there twice", g.ID, m)
			}
		}
		if !slices.Contains([]string{kindSelect, kindFastest, kindBalance, "random", kindTurns}, g.Type) {
			return fmt.Errorf("group %s: the type is select, urltest, balance or round-robin, not %q", g.ID, g.Type)
		}
		if g.Type == kindSelect && g.Default != "" && !slices.Contains(g.Members, g.Default) {
			return fmt.Errorf("group %s: the chosen server %q is not in it", g.ID, g.Default)
		}
		if g.Interval != "" {
			if d, err := time.ParseDuration(g.Interval); err != nil || d < minInterval {
				return fmt.Errorf("group %s: the interval is a time of at least %s, not %q", g.ID, minInterval, g.Interval)
			}
		}
	}
	return nil
}

func (f *format) inbound(raw json.RawMessage) error {
	var head struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return err
	}
	switch head.Type {
	case "tun":
		o := &tunOptions{}
		if err := strict(raw, o); err != nil {
			return err
		}
		switch {
		case f.tun != nil:
			return errors.New("only one tunnel interface is possible")
		case o.Stack != "" && !slices.Contains([]string{"gvisor", "mixed", "system"}, o.Stack):
			return fmt.Errorf("tun: the stack %q %s", o.Stack, notKnown)
		case o.AutoRoute && !canRoute:
			return errors.New("tun: auto_route works only in Windows: here the routes belong to the system or the firmware")
		case o.InterfaceName == "" && canRoute:
			o.InterfaceName = "UniConnect"
		case o.InterfaceName == "" || len(o.InterfaceName) > mostInterfaceName || strings.ContainsAny(o.InterfaceName, "/\\\t\n%"):
			return fmt.Errorf("tun: bad name of the interface %q", o.InterfaceName)
		}
		if o.MTU == 0 {
			o.MTU = 1500
		}
		if o.MTU < 1280 || o.MTU > mostMTU {
			return fmt.Errorf("tun: the mtu must be between 1280 and %d", mostMTU)
		}
		for _, a := range o.Address {
			p, err := netip.ParsePrefix(a)
			if err != nil {
				return fmt.Errorf("tun: bad address %q", a)
			}
			o.prefixes = append(o.prefixes, p)
		}
		if len(o.prefixes) == 0 {
			return errors.New("tun: no address")
		}
		for _, a := range o.Exclude {
			p, err := netip.ParsePrefix(a)
			if err != nil {
				return fmt.Errorf("tun: bad address %q", a)
			}
			o.exclude = append(o.exclude, p.Masked())
		}
		if o.Tag == "" {
			o.Tag = "tun"
		}
		f.bindInterface = f.bindInterface || o.AutoRoute
		f.tun = o
	case "direct":
		var o dnsOptions
		if err := strict(raw, &o); err != nil {
			return err
		}
		ip, err := netip.ParseAddr(o.Listen)
		if err != nil || o.ListenPort == 0 {
			return errors.New("direct: an address and a port to listen on are needed")
		}
		o.at = netip.AddrPortFrom(ip, o.ListenPort)
		if o.Tag == "" {
			o.Tag = "dns"
		}
		f.dnsIn = append(f.dnsIn, o)
	case "socks", "http", "mixed":
		var o proxyOptions
		if err := strict(raw, &o); err != nil {
			return err
		}
		if o.Listen == "" {
			o.Listen = "127.0.0.1"
		}
		ip, err := netip.ParseAddr(o.Listen)
		if err != nil || o.ListenPort == 0 {
			return fmt.Errorf("%s: an address and a port to listen on are needed", o.Type)
		}
		o.at = netip.AddrPortFrom(ip, o.ListenPort)
		if o.Tag == "" {
			o.Tag = o.Type
		}
		f.proxies = append(f.proxies, o)
	default:
		return fmt.Errorf("the type %q %s: tun, socks, http, mixed and direct (for DNS) are", head.Type, notKnown)
	}
	return nil
}

// experimental is where sing-box has the API.
func (f *format) experimental(raw json.RawMessage) error {
	if empty(raw) {
		return nil
	}
	var o struct {
		API   *apiOptions     `json:"clash_api"`
		Cache json.RawMessage `json:"cache_file"` // nothing has to be kept in a file here
	}
	if err := strict(raw, &o); err != nil {
		return fmt.Errorf("experimental: %w", err)
	}
	if o.API != nil && o.API.Listen != "" {
		if _, err := netip.ParseAddrPort(o.API.Listen); err != nil {
			return fmt.Errorf("the API: %q is not an address with a port", o.API.Listen)
		}
		f.api = o.API
	}
	return nil
}

// fixed is what cannot change while the core is running.
func (f *format) fixed() string {
	var b strings.Builder
	if f.tun != nil {
		fmt.Fprintln(&b, "tun", f.tun.Tag, f.tun.InterfaceName, f.tun.MTU, f.tun.prefixes, f.tun.AutoRoute, f.tun.StrictRoute, f.tun.exclude)
	}
	for _, o := range f.dnsIn {
		fmt.Fprintln(&b, "dns", o.Tag, o.at)
	}
	return b.String()
}

// oldServer reads a server of version 3 that is written like an outbound or an endpoint of the config of Desktop.
func oldServer(id string, outbound, endpoint json.RawMessage) (config.Server, error) {
	list, raw := "outbounds", outbound
	if endpoint != nil {
		list, raw = "endpoints", endpoint
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return config.Server{}, err
	}
	m["tag"] = id
	doc, err := json.Marshal(map[string]any{list: []any{m}})
	if err != nil {
		return config.Server{}, err
	}
	r, err := importer.Core(doc)
	switch {
	case err != nil:
		return config.Server{}, err
	case r.Left[id] != nil:
		return config.Server{}, r.Left[id]
	case len(r.Servers) != 1 || len(r.Groups) > 0:
		return config.Server{}, errors.New("one server is expected, not a chain or a balancer")
	}
	return r.Servers[0], nil
}
