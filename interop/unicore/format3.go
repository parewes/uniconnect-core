package unicore

// Config of version 3: the format of UniConnect itself. Servers of all protocols are written the same way, and the
// config says what is wanted ("Claude goes through this server with this DNS"), not how: the order of the rules, the DNS
// servers for every route and the rest are up to the core. What the format of version 3 means is in docs/FORMAT3.md.
//
// Here it is turned into the parts the program is made of. A config without "version": 3 is not touched.

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/sagernet/sing/common/json"

	"github.com/parewes/uniconnect-core/v2/interop/policyout"
	"github.com/parewes/uniconnect-core/v2/uni/config"
	"github.com/parewes/uniconnect-core/v2/uni/dns"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// The names of the parts of the program: a server cannot have them.
const (
	tagPolicy    = "policy"
	tagSystemDNS = "system"
	tagPolicyDNS = "policy"
)

type format3 struct {
	Version int                  `json:"version"`
	Servers []stdjson.RawMessage `json:"servers"`
	Groups  []config.Group       `json:"groups"`
	DNS     dns.Config           `json:"dns"`
	route.Config
	Sets    string `json:"sets"`    // the folder with lists (geosite-*.srs, geoip-*.srs)
	Catalog string `json:"catalog"` // a file with a newer catalog of services

	Adaptive *policyout.AdaptiveOptions `json:"adaptive"` // services to get through without a server

	// as in sing-box
	Inbounds     []map[string]any `json:"inbounds"`
	Log          map[string]any   `json:"log"`
	Experimental map[string]any   `json:"experimental"`
}

// server3 is a server that the format has no words for yet: an outbound or an endpoint of sing-box as it is, with the
// types "xray" and "clash" too.
type server3 struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Via      string         `json:"via"`
	Outbound map[string]any `json:"outbound"`
	Endpoint map[string]any `json:"endpoint"`
}

func strict(raw []byte, to any) error {
	d := stdjson.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(to)
}

// expand returns the config the program is built from, and whether it was one of version 3.
func expand(content []byte) ([]byte, bool, error) {
	plain, err := io.ReadAll(json.NewCommentFilter(bytes.NewReader(content)))
	if err != nil {
		return content, false, nil // whoever parses it will say what is wrong
	}
	var v struct {
		Version any `json:"version"`
	}
	if stdjson.Unmarshal(plain, &v) != nil || v.Version == nil {
		return content, false, nil
	}
	if v.Version != float64(3) {
		return nil, false, fmt.Errorf("decode config: version %v is not known, only 3 is", v.Version)
	}
	var f format3
	if err := strict(plain, &f); err != nil {
		return nil, true, fmt.Errorf("decode config: %w", err)
	}
	out, err := f.parts()
	if err != nil {
		return nil, true, fmt.Errorf("decode config: %w", err)
	}
	raw, err := stdjson.Marshal(out)
	return raw, true, err
}

func (f *format3) parts() (map[string]any, error) {
	type m = map[string]any
	seen := map[string]bool{}
	name := func(what, id string) error {
		switch {
		case id == "":
			return fmt.Errorf("a %s without an id", what)
		case slices.Contains([]string{route.Direct, route.Block, tagPolicy, tagSystemDNS}, id):
			return fmt.Errorf("a %s cannot be called %q", what, id)
		case seen[id]:
			return fmt.Errorf("the id %q is there twice", id)
		}
		seen[id] = true
		return nil
	}
	var outbounds, endpoints []any
	var vias []string
	for _, raw := range f.Servers {
		var s server3
		if err := stdjson.Unmarshal(raw, &s); err != nil {
			return nil, err
		}
		if err := name("server", s.ID); err != nil {
			return nil, err
		}
		if s.Via != "" {
			vias = append(vias, s.Via)
		}
		if part := s.Outbound; part != nil || s.Endpoint != nil {
			if err := strict(raw, &s); err != nil {
				return nil, fmt.Errorf("server %s: %w", s.ID, err)
			}
			if part == nil {
				part = s.Endpoint
			}
			part = maps.Clone(part)
			part["tag"] = s.ID
			if s.Via != "" {
				part["detour"] = s.Via
			}
			if s.Outbound != nil {
				outbounds = append(outbounds, part)
			} else {
				endpoints = append(endpoints, part)
			}
			continue
		}
		var own config.Server
		if err := strict(raw, &own); err != nil {
			return nil, fmt.Errorf("server %s: %w", s.ID, err)
		}
		via := own.Via
		if len(own.Unblock) > 0 { // a layer in front of the server
			u := m{}
			if err := stdjson.Unmarshal(own.Unblock, &u); err != nil {
				return nil, fmt.Errorf("server %s: unblock: %w", s.ID, err)
			}
			u["type"], u["tag"] = "unblock", s.ID+"/unblock"
			if via != "" {
				u["detour"] = via
			}
			outbounds = append(outbounds, u)
			via = s.ID + "/unblock"
		}
		own.Via, own.Unblock = "", nil
		part := m{"type": "uni", "tag": s.ID, "server": own}
		if via != "" {
			part["detour"] = via
		}
		outbounds = append(outbounds, part)
	}
	for _, g := range f.Groups {
		if err := name("group", g.ID); err != nil {
			return nil, err
		}
	}
	for _, g := range f.Groups {
		if len(g.Members) == 0 {
			return nil, fmt.Errorf("group %s is empty", g.ID)
		}
		for _, x := range g.Members {
			if !seen[x] && x != route.Direct {
				return nil, fmt.Errorf("group %s: there is no server or group %q", g.ID, x)
			}
		}
		part := m{"tag": g.ID, "outbounds": g.Members}
		if g.URL != "" {
			part["url"] = g.URL
		}
		if g.Interval != "" {
			part["interval"] = g.Interval
		}
		switch g.Type {
		case "select":
			part["type"], part["interrupt_exist_connections"] = "selector", true
			delete(part, "url")
			delete(part, "interval")
			if g.Default != "" {
				part["default"] = g.Default
			}
		case "urltest":
			part["type"] = "urltest"
		case "balance", "random":
			part["type"] = "balance"
		case "round-robin":
			part["type"], part["strategy"] = "balance", "round-robin"
		default:
			return nil, fmt.Errorf("group %s: the type is select, urltest, balance or round-robin, not %q", g.ID, g.Type)
		}
		outbounds = append(outbounds, part)
	}
	for _, v := range vias {
		if !seen[v] {
			return nil, fmt.Errorf("via: there is no server or group %q", v)
		}
	}
	// what the rules lead to: only these depend on the policy, the other servers stay as they are when it changes
	targets := []string{route.Direct}
	add := func(id string) {
		if seen[id] && !slices.Contains(targets, id) {
			targets = append(targets, id)
		}
	}
	add(f.Default)
	add(f.LAN)
	programs := false
	for _, s := range f.Services {
		add(s.Route)
		programs = programs || s.Route != ""
	}
	for _, r := range f.Rules {
		add(r.Route)
		programs = programs || len(r.App)+len(r.Path)+len(r.Service) > 0
	}
	programs = programs || f.Adaptive != nil && len(f.Adaptive.Services) > 0
	for _, p := range f.DNS.Profiles {
		add(p.Via)
	}
	if f.Default == "" {
		return nil, errors.New(`"default" is missing: the server, the group or "direct" for everything without a rule`)
	}
	policy := m{"type": policyout.Type, "tag": tagPolicy, "outbounds": targets, "route": f.Config, "dns": f.DNS, "system": tagSystemDNS}
	if f.Sets != "" {
		policy["sets"] = f.Sets
	}
	if f.Catalog != "" {
		policy["catalog"] = f.Catalog
	}
	if f.Adaptive != nil {
		policy["adaptive"] = f.Adaptive
	}
	outbounds = append(outbounds, m{"type": "direct", "tag": route.Direct}, policy)
	tun := slices.ContainsFunc(f.Inbounds, func(x m) bool { return strings.EqualFold(str(x, "type"), "tun") })
	out := m{
		"inbounds":  f.Inbounds,
		"outbounds": outbounds,
		"dns": m{"servers": []any{m{"type": "local", "tag": tagSystemDNS}, m{"type": policyout.Type, "tag": tagPolicyDNS, "policy": tagPolicy}},
			"final": tagPolicyDNS, "disable_cache": true}, // the cache is ours: one name may have different answers for different services
		"route": m{
			"rules": []any{
				m{"action": "sniff"},
				m{"protocol": "dns", "action": "hijack-dns"},
				m{"network": "icmp", "ip_is_private": true, "outbound": route.Direct},
			},
			"final": tagPolicy, "default_domain_resolver": tagSystemDNS, "find_process": programs, "auto_detect_interface": tun,
		},
	}
	if len(endpoints) > 0 {
		out["endpoints"] = endpoints
	}
	if f.Log != nil {
		out["log"] = f.Log
	}
	if f.Experimental != nil {
		out["experimental"] = f.Experimental
	}
	return out, nil
}

// policyOf is the outbound that decides, if the config is of version 3.
func (i *Instance) policyOf() *policyout.Outbound {
	p, _ := i.reload.live.view.Load().byTag[tagPolicy].(*policyout.Outbound)
	return p
}

// Adaptive says how the services of "adaptive" are got through at the moment.
func (i *Instance) Adaptive() policyout.AdaptiveStatus { return i.guard.Status() }

// Adapt looks for a way for a service now, without waiting for connections to fail. It takes up to a minute and a half.
func (i *Instance) Adapt(ctx context.Context, service string) error {
	return i.guard.Pick(ctx, service)
}

// Explain says where a connection would go and why, for a config of version 3. Nothing is dialed.
func (i *Instance) Explain(c route.Conn) (policyout.Explanation, error) {
	p := i.policyOf()
	if p == nil {
		return policyout.Explanation{}, errors.New("only a config of version 3 can explain its rules")
	}
	return p.Explain(c), nil
}
