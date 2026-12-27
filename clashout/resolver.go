package clashout

import (
	"context"
	"net/netip"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/miekg/dns"
)

// Имя сервера (Endpoint AmneziaWG, server у Hysteria, AnyTLS…) mihomo разрешает своим DNS, который внутри
// ядра не настроен: имя искалось мимо DNS из конфига и находилось не всегда. Подставляем ему DNS ядра —
// тот же default_domain_resolver, которым пользуются собственные исходящие sing-box.
type coreResolver struct {
	router adapter.DNSRouter
	ctx    context.Context
}

// Каким DNS спрашивать, выясняется при каждом запросе: конфиг ядра меняется на ходу, и сервер, взятый однажды,
// к следующему запросу может быть уже закрыт.
func (r *coreResolver) options() (adapter.DNSQueryOptions, error) {
	return dialer.NewDNSQueryOptions(r.ctx, nil, false)
}

// Переменная mihomo глобальная: ставим мост один раз, а при перезапуске ядра меняем то, на что он смотрит.
var (
	currentResolver atomic.Pointer[coreResolver]
	installed       atomic.Bool
)

func useCoreResolver(ctx context.Context, router adapter.DNSRouter) error {
	if router == nil {
		return nil
	}
	r := &coreResolver{router: router, ctx: ctx}
	if _, err := r.options(); err != nil {
		return err
	}
	currentResolver.Store(r)
	if installed.CompareAndSwap(false, true) {
		resolver.ProxyServerHostResolver = bridge{}
	}
	return nil
}

type bridge struct{}

var _ resolver.Resolver = bridge{}

func (bridge) lookup(ctx context.Context, host string, strategy C.DomainStrategy) ([]netip.Addr, error) {
	// mihomo спрашивает и готовые адреса (server: 1.2.3.4) — их в DNS искать нечего
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}
	r := currentResolver.Load()
	options, err := r.options()
	if err != nil {
		return nil, err
	}
	if strategy != C.DomainStrategyAsIS {
		options.Strategy = strategy
	}
	addrs, err := r.router.Lookup(ctx, host, options)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, E.Extend(resolver.ErrIPNotFound, host)
	}
	return addrs, nil
}

func (b bridge) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return b.lookup(ctx, host, C.DomainStrategyAsIS)
}

func (b bridge) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return b.lookup(ctx, host, C.DomainStrategyIPv4Only)
}

func (b bridge) LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
	return b.lookup(ctx, host, C.DomainStrategyIPv6Only)
}

// ECH-ключ из DNS: тот же путь, что у обычного запроса.
func (bridge) ResolveECH(ctx context.Context, host string) ([]byte, error) {
	return resolver.ResolveECHWithResolver(ctx, host, resolver.SystemResolver)
}

func (bridge) ExchangeContext(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	r := currentResolver.Load()
	options, err := r.options()
	if err != nil {
		return nil, err
	}
	return r.router.Exchange(ctx, m, options)
}

// Invalid у mihomo означает «настроен, можно спрашивать».
func (bridge) Invalid() bool    { return true }
func (bridge) ClearCache()      {}
func (bridge) ResetConnection() {}
