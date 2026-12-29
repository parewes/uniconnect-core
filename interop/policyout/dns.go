package policyout

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	sbdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// TransportOptions of the DNS server "policy": the outbound that decides.
type TransportOptions struct {
	Policy string `json:"policy"`
}

func RegisterTransport(registry *sbdns.TransportRegistry) {
	sbdns.RegisterTransport[TransportOptions](registry, Type, NewTransport)
}

// Transport hands the queries over to the outbound. It looks for the outbound every time: after a reload it is another one.
type Transport struct {
	sbdns.TransportAdapter
	manager adapter.OutboundManager
	policy  string
}

func NewTransport(ctx context.Context, _ log.ContextLogger, tag string, o TransportOptions) (adapter.DNSTransport, error) {
	return &Transport{TransportAdapter: sbdns.NewTransportAdapter(Type, tag, nil), manager: service.FromContext[adapter.OutboundManager](ctx), policy: o.Policy}, nil
}

func (t *Transport) Start(adapter.StartStage, *adapter.Scope) error { return nil }

func (t *Transport) find() (*Outbound, error) {
	o, _ := t.manager.Outbound(t.policy)
	if h, ok := o.(*Outbound); ok {
		return h, nil
	}
	return nil, E.New("outbound not found: ", t.policy)
}

func (t *Transport) Reset() {
	if h, err := t.find(); err == nil {
		h.resolver.Reset()
	}
}

func (t *Transport) Exchange(ctx context.Context, q *mdns.Msg) (*mdns.Msg, error) {
	h, err := t.find()
	if err != nil {
		return nil, err
	}
	return h.Exchange(ctx, q)
}

func (t *Transport) ExchangeAsync(ctx context.Context, q *mdns.Msg, callback func(*mdns.Msg, error)) {
	go func() { callback(t.Exchange(ctx, q)) }()
}

// set is a list of sing-box: it knows domains and addresses.
type set []adapter.HeadlessRule

func (s set) Match(domain string, ip netip.Addr) bool {
	for _, r := range s {
		md := &adapter.InboundContext{Domain: domain}
		if ip.IsValid() {
			md.Destination = M.SocksaddrFrom(ip, 0)
		}
		if r.Match(md) {
			return true
		}
	}
	return false
}

func readSet(ctx context.Context, base string) (route.Set, error) {
	var list option.PlainRuleSetCompat
	raw, err := os.ReadFile(base + ".srs")
	if err == nil {
		list, err = srs.Read(bytes.NewReader(raw), false)
	} else if raw, err2 := os.ReadFile(base + ".json"); err2 == nil {
		list, err = json.UnmarshalExtended[option.PlainRuleSetCompat](raw)
	} else if errors.Is(err, os.ErrNotExist) {
		return nil, route.ErrNoSet
	}
	if err != nil {
		return nil, err
	}
	plain, err := list.Upgrade()
	if err != nil {
		return nil, err
	}
	var out set
	for _, o := range plain.Rules {
		r, err := R.NewHeadlessRule(ctx, o)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}
