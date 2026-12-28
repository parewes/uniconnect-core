package uniout

import (
	"context"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/config"
	unidns "github.com/parewes/uniconnect-core/v2/uni/dns"
	"github.com/parewes/uniconnect-core/v2/uni/importer"
)

// Registry creates outbounds: on the new engine if it is up to the server, on the old ones otherwise.
type Registry struct {
	adapter.OutboundRegistry // the old engines
	off                      bool

	mu  sync.Mutex
	why map[string]string
}

// NewRegistry: with off everything stays on the old engines.
func NewRegistry(old adapter.OutboundRegistry, off bool) *Registry {
	return &Registry{OutboundRegistry: old, off: off, why: map[string]string{}}
}

// Why says why the server is on an old engine; empty if it is not or if the new one does not know its type at all.
func (r *Registry) Why(tag string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.why[tag]
}

func (r *Registry) note(tag, why string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if why == "" {
		delete(r.why, tag)
	} else {
		r.why[tag] = why
	}
}

func (r *Registry) CreateOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, typ string, options any) (adapter.Outbound, error) {
	why := ""
	switch typ {
	case "naive":
		if naiveChrome { // it has the network code of Chrome inside: a better disguise than ours
			break
		}
		fallthrough
	case "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria2", "tuic", "anytls", "xray", "clash", "ssh", "snell", "shadowtls", "hysteria":
		why = "the new engine is switched off"
		if !r.off {
			o, err := create(ctx, logger, tag, typ, options)
			if err == nil {
				r.note(tag, "")
				return o, nil
			}
			why = err.Error()
		}
	}
	o, err := r.OutboundRegistry.CreateOutbound(ctx, router, logger, tag, typ, options)
	if err != nil {
		return nil, err
	}
	r.note(tag, why)
	if why != "" && !r.off {
		logger.Debug("stays on the old engine: ", why)
	}
	return o, nil
}

func create(ctx context.Context, logger log.ContextLogger, tag, typ string, options any) (h *Outbound, err error) {
	defer func() { // the old engine must get its chance whatever is in the config
		if x := recover(); x != nil {
			h, err = nil, fmt.Errorf("unexpected: %v", x)
		}
	}()
	if ntp.TimeFuncFromContext(ctx) != nil {
		return nil, errors.New("the clock of the config (ntp) is not in the new engine yet")
	}
	var dial option.DialerOptions
	if w, ok := options.(option.DialerOptionsWrapper); ok {
		dial = w.TakeDialerOptions()
	}
	p, networks, err := read(ctx, typ, options, dial)
	if err != nil {
		return nil, err
	}
	for _, s := range p.used {
		if why := untested(s); why != "" {
			return nil, errors.New(why + notTested)
		}
	}
	return assemble(ctx, logger, tag, typ, p, networks, dial)
}

// plan is what stands behind one outbound: a server, a chain of them or a balancer.
type plan struct {
	servers []config.Server
	groups  []config.Group
	main    string
	used    []*config.Server // those that main leads to
}

func single(s *config.Server) *plan {
	if s.ID == "" {
		s.ID = "server"
	}
	p := &plan{servers: []config.Server{*s}, main: s.ID}
	p.used = []*config.Server{&p.servers[0]}
	return p
}

// reach fills used in.
func (p *plan) reach() error {
	seen := map[string]bool{}
	var visit func(id string) error
	visit = func(id string) error {
		if id == "" || seen[id] {
			return nil
		}
		seen[id] = true
		for i := range p.servers {
			if s := &p.servers[i]; s.ID == id {
				p.used = append(p.used, s)
				return visit(s.Via)
			}
		}
		for i := range p.groups {
			if g := &p.groups[i]; g.ID == id {
				for _, m := range append(slices.Clone(g.Members), g.Default) {
					if err := visit(m); err != nil {
						return err
					}
				}
				return nil
			}
		}
		return fmt.Errorf("%q is not here", id)
	}
	return visit(p.main)
}

func (p *plan) build(via uni.Dialer, env config.Env) (uni.Outbound, error) {
	if len(p.groups) == 0 && p.used[0].Via == "" {
		return p.used[0].Build(via, env)
	}
	env.Direct = via
	set, err := config.NewSetWithGroups(p.servers, p.groups, env)
	if err != nil {
		return nil, err
	}
	o, err := set.Outbound(p.main)
	if err != nil {
		_ = set.Close()
		return nil, err
	}
	return together{o, set}, nil
}

// together closes everything that stands behind an outbound.
type together struct {
	uni.Outbound
	set *config.Set
}

func (t together) Close() error { return errors.Join(t.Outbound.Close(), t.set.Close()) }

const notTested = " has not been tested on the new engine yet"

// Native is an outbound with a server in the format of UniConnect (package uni/config).
const Native = "uni"

type NativeOptions struct {
	option.DialerOptions
	Server stdjson.RawMessage `json:"server"`
}

// RegisterNative adds the type "uni". There is no old engine for these servers: what has not been tested runs too, but the
// list of engines says so.
func RegisterNative(registry *outbound.Registry) {
	outbound.Register[NativeOptions](registry, Native, func(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, o NativeOptions) (adapter.Outbound, error) {
		s := &config.Server{}
		if err := stdjson.Unmarshal(o.Server, s); err != nil {
			return nil, err
		}
		if s.Protocol == config.WireGuardP && s.WireGuard == nil {
			return nil, errors.New("wireguard: no keys")
		}
		networks := []string{N.NetworkTCP, N.NetworkUDP}
		if onlyTCP(s) {
			networks = networks[:1]
		}
		h, err := assemble(ctx, logger, tag, s.Protocol, single(s), networks, o.DialerOptions)
		if err != nil {
			return nil, err
		}
		if why := untested(s); why != "" {
			h.note = why + notTested
			logger.Warn(h.note)
		}
		return h, nil
	})
}

func assemble(ctx context.Context, logger log.ContextLogger, tag, typ string, p *plan, networks []string, dial option.DialerOptions) (*Outbound, error) {
	d, err := dialer.New(ctx, dial, slices.ContainsFunc(p.used, hasDomain))
	if err != nil {
		return nil, err
	}
	v := &via{dialer: d, tag: tag, direct: dial.Detour == ""}
	dns := service.FromContext[adapter.DNSRouter](ctx)
	env := config.Env{RootCAs: adapter.RootPoolFromContext(ctx), Resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
		if dns == nil {
			return nil, errors.New("no DNS for " + host)
		}
		return dns.Lookup(ctx, host, adapter.DNSQueryOptions{})
	}, ECH: func(ctx context.Context, name string) ([]byte, time.Duration, error) {
		if dns == nil {
			return nil, 0, errors.New("no DNS for " + name)
		}
		r, err := dns.Exchange(ctx, unidns.ECHQuestion(name), adapter.DNSQueryOptions{})
		if err != nil {
			return nil, 0, err
		}
		return unidns.ECHKeys(r)
	}}
	h := &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(typ, tag, networks, dial),
		logger:  logger,
		build:   func() (uni.Outbound, error) { return p.build(v, env) },
		via:     v,
		tunnel:  len(p.used) == 1 && p.used[0].Protocol == config.WireGuardP,
		shared:  slices.ContainsFunc(p.used, shared),
	}
	o, err := h.build() // dials nothing, but finds the mistakes
	if err != nil {
		return nil, err
	}
	h.cur = &instance{Outbound: o}
	return h, nil
}

// shared: many connections of programs go in one to the server.
func shared(s *config.Server) bool {
	switch s.Protocol {
	case config.Hysteria, config.Tuic, config.HysteriaV1, config.SSHProto, config.MieruProto, config.NaiveProto, config.Trust:
		return true
	}
	if t := s.Transport; t != nil && slices.Contains([]string{"grpc", "http", "xhttp"}, t.Type) {
		return true
	}
	return s.Multiplex != nil
}

func object(ctx context.Context, v any) (map[string]any, error) {
	b, err := json.MarshalContext(ctx, v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, stdjson.Unmarshal(b, &m)
}

// read translates the options of an outbound and says which networks it carries. Anything the importer would only warn
// about is an error here: the old engine knows what to do with it.
func read(ctx context.Context, typ string, options any, dial option.DialerOptions) (*plan, []string, error) {
	m, err := object(ctx, options)
	if err != nil {
		return nil, nil, err
	}
	own, err := object(ctx, dial) // the dialer of sing-box takes care of these
	if err != nil {
		return nil, nil, err
	}
	for k := range own {
		delete(m, k)
	}
	networks := []string{N.NetworkTCP, N.NetworkUDP}
	switch x := m["network"].(type) {
	case string:
		networks = []string{x}
	case []any:
		networks = nil
		for _, v := range x {
			if s, ok := v.(string); ok {
				networks = append(networks, s)
			}
		}
	}
	delete(m, "network")
	m["type"], m["tag"] = typ, "server"
	raw, err := stdjson.Marshal(map[string]any{"outbounds": []any{m}})
	if err != nil {
		return nil, nil, err
	}
	r, err := importer.Core(raw)
	switch {
	case err != nil:
		return nil, nil, err
	case len(r.Warnings) > 0:
		return nil, nil, errors.New(strings.ReplaceAll(strings.Join(r.Warnings, "; "), "server.", ""))
	case len(r.Servers) == 0:
		return nil, nil, errors.New("there is no server in it")
	}
	p := &plan{servers: r.Servers, groups: r.Groups, main: "server"} // the tag it was given above
	if err := p.reach(); err != nil {
		return nil, nil, err
	}
	for _, s := range p.used {
		if typ == "xray" && s.Protocol == config.VLESS && s.TLS == nil && (s.Encryption == "" || s.Encryption == "none") && !private(s.Address) {
			return nil, nil, errors.New("VLESS without encryption: Xray lets it go only to private addresses") // and says so itself
		}
	}
	s := p.used[0]
	if typ == "clash" { // mihomo carries UDP only if told to, except for these two
		if p, _ := m["proxy"].(map[string]any); p["udp"] != true && !slices.Contains([]string{config.Hysteria, config.Tuic, config.HysteriaV1, config.SudokuProto}, s.Protocol) {
			networks = []string{N.NetworkTCP}
		}
	}
	if len(p.groups) == 0 && onlyTCP(s) || !slices.ContainsFunc(p.used, func(s *config.Server) bool { return !onlyTCP(s) }) {
		networks = []string{N.NetworkTCP}
	}
	return p, networks, nil
}

func onlyTCP(s *config.Server) bool {
	switch s.Protocol {
	case config.HTTP, config.SSHProto, config.Pipe:
		return true
	case config.NaiveProto:
		return !s.UDPOverTCP
	case config.SnellProto:
		return s.Snell != nil && (s.Snell.Version == 1 || s.Snell.Version == 2)
	}
	return false
}

func private(address string) bool {
	ip, err := netip.ParseAddr(strings.Trim(address, "[]"))
	return err == nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast())
}

func hasDomain(s *config.Server) bool {
	names := []string{s.Address}
	if s.WireGuard != nil {
		names = nil
		for _, p := range s.WireGuard.Peers {
			names = append(names, p.Address)
		}
	}
	if s.Transport != nil && s.Transport.Download != nil {
		names = append(names, s.Transport.Download.Address)
	}
	return slices.ContainsFunc(names, func(n string) bool { return uni.NewTarget(n, 0).IsDomain() })
}

// The lists below are what the tests of unicore go through (native, third, real_servers). Something new is added there first.
var (
	testedFingerprints = []string{"", "chrome", "firefox", "safari", "ios", "edge", "random"}
	testedMethods      = []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"}
)

// untested names what of the server has not been checked against a real server; empty: all of it has.
func untested(s *config.Server) string {
	switch s.Protocol {
	case config.Trojan, config.Hysteria, config.Tuic, config.AnyTLSProto:
		if s.TLS == nil {
			return s.Protocol + " without TLS"
		}
	case config.SOCKS:
		if s.TLS != nil {
			return "SOCKS5 over TLS"
		}
	case config.VMess:
		if s.Security == "zero" {
			return "VMess without a checksum"
		}
	case config.Shadowsocks:
		if !slices.Contains(testedMethods, strings.ToLower(s.Method)) {
			return "the Shadowsocks method " + s.Method
		}
		if t := s.Transport; t != nil && !slices.Contains([]string{"obfs-http", "obfs-tls", "shadowtls", "restls", "ws", "httpupgrade"}, t.Type) || t == nil && s.TLS != nil {
			return "Shadowsocks over another transport"
		}
	case config.WireGuardP:
		if len(s.WireGuard.Peers) > 1 {
			return "WireGuard with several servers"
		}
	case config.HysteriaV1, config.NaiveProto, config.Trust:
		if s.TLS == nil {
			return s.Protocol + " without TLS"
		}
	case config.MieruProto:
		if s.Mieru != nil && s.Mieru.Pattern != "" {
			return "a traffic pattern of mieru"
		}
	}
	if why := untestedTLS(s.TLS); why != "" {
		return why
	}
	return untestedTransport(s.Transport, s.TLS)
}

func untestedTLS(t *config.TLS) string {
	switch {
	case t == nil:
	case !slices.Contains(testedFingerprints, strings.ToLower(t.Fingerprint)):
		return "the browser fingerprint " + t.Fingerprint
	case t.ECH != nil && !slices.Contains([]string{"", "chrome", "firefox"}, strings.ToLower(t.Fingerprint)):
		return "ECH with the fingerprint " + t.Fingerprint
	case t.Reality != nil && t.Reality.MLDSA65 != "":
		return "REALITY with ML-DSA-65"
	}
	return ""
}

func untestedTransport(t *config.Transport, tls *config.TLS) string {
	if t == nil {
		return ""
	}
	switch t.Type {
	case "shadowtls", "restls":
		if tls != nil && tls.ECH != nil {
			return "ECH with " + t.Type
		}
	case "ws":
		if t.EarlyData > 0 && !strings.EqualFold(t.EarlyDataHeader, "Sec-WebSocket-Protocol") {
			return "early data of WebSocket outside of Sec-WebSocket-Protocol"
		}
	case "http":
		if tls == nil {
			return "the transport http without TLS"
		}
	case "xhttp":
		if d := t.Download; d != nil {
			if why := untestedTLS(d.TLS); why != "" {
				return why
			}
			return untestedTransport(d.Transport, d.TLS)
		}
	}
	return ""
}
