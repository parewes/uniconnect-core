package unicore

// Живое ядро: правила, DNS, серверы и группы меняются, а TUN, порты и открытые соединения остаются.
//
// sing-box собирает всё один раз в box.New: каждая часть берёт маршрутизатор, DNS и списки выходов из реестра служб
// в контексте. Реестр здесь свой: вместо настоящих частей он выдаёт обёртки (liveRouter, liveDNS, liveOutbounds…),
// которые смотрят на текущее поколение. Сменить правила = собрать рядом новое поколение и переставить указатель
// (см. reload.go). Всё, что держит обёртки, — TUN, входы, API, серверы — об этом даже не узнаёт.
//
// Каждому серверу, группе, DNS-серверу и локальному порту даётся собственный adapter.Scope (owned): в самом sing-box
// закрыть можно только всё сразу, а при смене правил закрываются лишь те, кого в новом конфиге нет.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/route"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/parewes/uniconnect-core/v2/interop/policyout"
)

// live — то, что переживает смену правил.
type live struct {
	router   liveRouter
	dns      liveDNS
	current  lookup // то, что видят все: текущее поколение
	view     atomic.Pointer[view]
	outbound adapter.OutboundManager // менеджеры самого box: нужны, пока поколения ещё нет
	endpoint adapter.EndpointManager
	inbound  adapter.InboundManager
	dnsTr    adapter.DNSTransportManager
	http     adapter.HTTPClientManager

	trackers []adapter.ConnectionTracker // конфиг версии 3: учёт соединений ведёт policyout; список готов до запуска
}

// Trackers — учёт соединений для policyout: маршрутизатор sing-box при конфиге версии 3 не знает, куда они ушли.
func (l *live) Trackers() []adapter.ConnectionTracker { return l.trackers }

func newLive() *live {
	l := &live{}
	l.current.live = l
	return l
}

// view — поколение: всё, на что могут сослаться правила. После публикации не меняется.
type view struct {
	outbounds  []adapter.Outbound // без endpoint'ов, как в менеджере sing-box
	endpoints  []adapter.Endpoint
	transports []adapter.DNSTransport
	inbounds   []adapter.Inbound
	byTag      map[string]adapter.Outbound // выходы и endpoint'ы вместе
	epByTag    map[string]adapter.Endpoint
	trByTag    map[string]adapter.DNSTransport
	inByTag    map[string]adapter.Inbound
	def        adapter.Outbound
	defTr      adapter.DNSTransport
	fakeIP     adapter.FakeIPTransport
	nodes      map[string]*node // «o:тег», «d:тег», «i:тег»
	refs       references
}

// references — на кого ссылаются правила поколения: таким серверам sing-box держит готовые соединения.
type references struct{ outbounds, dns []string }

func newView() *view {
	return &view{
		byTag:   map[string]adapter.Outbound{},
		epByTag: map[string]adapter.Endpoint{},
		trByTag: map[string]adapter.DNSTransport{},
		inByTag: map[string]adapter.Inbound{},
		nodes:   map[string]*node{},
	}
}

// lookup — «кто сейчас под этим тегом». Пока поколение собирается, его части видят друг друга (pending),
// а после публикации — всегда текущее.
type lookup struct {
	live    *live
	pending atomic.Pointer[view]
}

func (k *lookup) view() *view {
	if v := k.pending.Load(); v != nil {
		return v
	}
	return k.live.view.Load()
}

// ---------- реестр служб ----------

type registry struct {
	service.Registry
	live *live
}

func (r *registry) Register(serviceType any, svc any) any {
	l := r.live
	switch serviceType.(type) {
	case *adapter.Router:
		l.router.set(svc.(adapter.Router))
		svc = adapter.Router(&l.router)
	case *adapter.DNSRouter:
		l.dns.set(svc.(adapter.DNSRouter))
		svc = adapter.DNSRouter(&l.dns)
	case *adapter.OutboundManager:
		l.outbound = svc.(adapter.OutboundManager)
		svc = adapter.OutboundManager(&liveOutbounds{&l.current})
	case *adapter.EndpointManager:
		l.endpoint = svc.(adapter.EndpointManager)
		svc = adapter.EndpointManager(&liveEndpoints{&l.current})
	case *adapter.InboundManager:
		l.inbound = svc.(adapter.InboundManager)
		svc = adapter.InboundManager(&liveInbounds{&l.current})
	case *adapter.DNSTransportManager:
		l.dnsTr = svc.(adapter.DNSTransportManager)
		svc = adapter.DNSTransportManager(&liveTransports{&l.current})
	case *adapter.HTTPClientManager:
		l.http = svc.(adapter.HTTPClientManager)
		svc = adapter.HTTPClientManager(&liveHTTP{l.http, l})
	}
	return r.Registry.Register(serviceType, svc)
}

// Clone — копия для сборки поколения: в неё регистрируются уже настоящие части, без обёрток.
func (r *registry) Clone() service.Registry { return r.Registry.Clone() }

// liveContext — контекст для box.New: реестр с обёртками и создание частей с собственным сроком жизни.
func liveContext(ctx context.Context, l *live) context.Context {
	reg := service.RegistryFromContext(ctx).Clone()
	ctx = service.ContextWithRegistry(ctx, reg)
	service.MustRegister[adapter.InboundRegistry](ctx, &inboundRegistry{service.FromContext[adapter.InboundRegistry](ctx), l})
	service.MustRegister[adapter.OutboundRegistry](ctx, &outboundRegistry{service.FromContext[adapter.OutboundRegistry](ctx), l})
	service.MustRegister[adapter.EndpointRegistry](ctx, &endpointRegistry{service.FromContext[adapter.EndpointRegistry](ctx), l})
	service.MustRegister[adapter.DNSTransportRegistry](ctx, &transportRegistry{service.FromContext[adapter.DNSTransportRegistry](ctx)})
	service.MustRegister[policyout.Trackers](ctx, l)
	return service.ContextWithRegistry(ctx, &registry{Registry: reg, live: l})
}

// ---------- собственный срок жизни частей ----------

type owned struct {
	access sync.Mutex
	logger log.ContextLogger
	scope  *adapter.Scope
	closed bool
}

func (o *owned) start(ctx context.Context, name string, part adapter.Lifecycle, stage adapter.StartStage) (first bool, err error) {
	o.access.Lock()
	if o.closed {
		o.access.Unlock()
		return false, os.ErrClosed
	}
	if o.scope == nil {
		o.scope, first = adapter.NewScope(ctx, o.logger), true
	}
	scope := o.scope
	o.access.Unlock()
	return first, scope.Start(name, part, stage)
}

func (o *owned) close() error {
	if o == nil {
		return nil
	}
	o.access.Lock()
	scope, closed := o.scope, o.closed
	o.closed = true
	o.access.Unlock()
	if scope == nil || closed {
		return nil
	}
	return scope.Close()
}

// startIn — запуск из box: часть закроется вместе с ним, если её не закрыли раньше.
func (o *owned) startIn(parent *adapter.Scope, name string, part adapter.Lifecycle, stage adapter.StartStage) error {
	first, err := o.start(parent.Context(), name, part, stage)
	if first {
		parent.Add(o.close)
	}
	return err
}

type ownedOutbound struct {
	adapter.Outbound
	own *owned
}

func (o *ownedOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	part, ok := o.Outbound.(adapter.Lifecycle)
	if !ok {
		return nil
	}
	return o.own.startIn(scope, partName("outbound", o.Outbound), part, stage)
}

type ownedEndpoint struct {
	adapter.Endpoint
	own *owned
}

func (e *ownedEndpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	return e.own.startIn(scope, partName("endpoint", e.Endpoint), e.Endpoint, stage)
}

type ownedTransport struct {
	adapter.DNSTransport
	own *owned
}

func (t *ownedTransport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	return t.own.startIn(scope, partName("dns", t.DNSTransport), t.DNSTransport, stage)
}

type ownedInbound struct {
	adapter.Inbound
	own *owned
}

func (i *ownedInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	return i.own.startIn(scope, partName("inbound", i.Inbound), i.Inbound, stage)
}

func partName(kind string, part interface {
	Type() string
	Tag() string
}) string {
	return kind + "/" + part.Type() + "[" + part.Tag() + "]"
}

// Настоящая часть без обёртки: sing-box проверяет типы (группа? endpoint? селектор?), и обёртка их бы скрыла.
func bareOutbound(o adapter.Outbound) (adapter.Outbound, *owned) {
	switch x := o.(type) {
	case *ownedOutbound:
		return x.Outbound, x.own
	case *ownedEndpoint:
		return x.Endpoint, x.own
	}
	return o, nil
}

func bareEndpoint(e adapter.Endpoint) (adapter.Endpoint, *owned) {
	if x, ok := e.(*ownedEndpoint); ok {
		return x.Endpoint, x.own
	}
	return e, nil
}

func bareTransport(t adapter.DNSTransport) (adapter.DNSTransport, *owned) {
	if x, ok := t.(*ownedTransport); ok {
		return x.DNSTransport, x.own
	}
	return t, nil
}

func bareInbound(i adapter.Inbound) (adapter.Inbound, *owned) {
	switch x := i.(type) {
	case *ownedInbound:
		return x.Inbound, x.own
	case *ownedEndpoint:
		return x.Endpoint, x.own
	}
	return i, nil
}

// swapInbound — входы, которые можно пересоздать отдельно: обычные локальные порты. TUN сюда не входит.
func swapInbound(typ string) bool {
	return typ == C.TypeSOCKS || typ == C.TypeHTTP || typ == C.TypeMixed
}

type inboundRegistry struct {
	adapter.InboundRegistry
	live *live
}

func (r *inboundRegistry) Create(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, typ string, options any) (adapter.Inbound, error) {
	in, err := r.InboundRegistry.Create(ctx, &r.live.router, logger, tag, typ, options)
	if err != nil || !swapInbound(typ) {
		return in, err
	}
	return &ownedInbound{in, &owned{logger: logger}}, nil
}

type outboundRegistry struct {
	adapter.OutboundRegistry
	live *live
}

func (r *outboundRegistry) CreateOutbound(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, typ string, options any) (adapter.Outbound, error) {
	out, err := r.OutboundRegistry.CreateOutbound(ctx, &r.live.router, logger, tag, typ, options)
	if err != nil {
		return nil, err
	}
	return &ownedOutbound{out, &owned{logger: logger}}, nil
}

type endpointRegistry struct {
	adapter.EndpointRegistry
	live *live
}

func (r *endpointRegistry) Create(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, typ string, options any) (adapter.Endpoint, error) {
	ep, err := r.EndpointRegistry.Create(ctx, &r.live.router, logger, tag, typ, options)
	if err != nil {
		return nil, err
	}
	return &ownedEndpoint{ep, &owned{logger: logger}}, nil
}

type transportRegistry struct{ adapter.DNSTransportRegistry }

func (r *transportRegistry) CreateDNSTransport(ctx context.Context, logger log.ContextLogger, tag string, typ string, options any) (adapter.DNSTransport, error) {
	tr, err := r.DNSTransportRegistry.CreateDNSTransport(ctx, logger, tag, typ, options)
	if err != nil || typ == C.DNSTypeFakeIP { // FakeIP менеджер box узнаёт по типу: обёртка его бы спрятала
		return tr, err
	}
	return &ownedTransport{tr, &owned{logger: logger}}, nil
}

// ---------- маршрутизатор ----------

type routerRef struct{ adapter.Router }

type liveRouter struct{ cur atomic.Pointer[routerRef] }

var _ adapter.Router = (*liveRouter)(nil)

func (r *liveRouter) set(next adapter.Router) { r.cur.Store(&routerRef{next}) }
func (r *liveRouter) get() adapter.Router     { return r.cur.Load().Router }

func (r *liveRouter) Start(adapter.StartStage, *adapter.Scope) error { return nil }

func (r *liveRouter) RouteConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext) error {
	//nolint:staticcheck
	return r.get().RouteConnection(ctx, conn, metadata)
}

func (r *liveRouter) RoutePacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext) error {
	//nolint:staticcheck
	return r.get().RoutePacketConnection(ctx, conn, metadata)
}

func (r *liveRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.get().RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (r *liveRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.get().RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (r *liveRouter) PreMatch(metadata adapter.InboundContext, firstPacket []byte) adapter.PreMatchResult {
	return r.get().PreMatch(metadata, firstPacket)
}

func (r *liveRouter) HijackDNSPacket(ctx context.Context, payload []byte, writer N.PacketWriter, metadata adapter.InboundContext) {
	r.get().HijackDNSPacket(ctx, payload, writer, metadata)
}

func (r *liveRouter) RuleSet(tag string) (adapter.RuleSet, bool) { return r.get().RuleSet(tag) }
func (r *liveRouter) Rules() []adapter.Rule                      { return r.get().Rules() }
func (r *liveRouter) NeedFindProcess() bool                      { return r.get().NeedFindProcess() }
func (r *liveRouter) NeedFindNeighbor() bool                     { return r.get().NeedFindNeighbor() }
func (r *liveRouter) NeighborResolver() adapter.NeighborResolver { return r.get().NeighborResolver() }
func (r *liveRouter) ResetNetwork()                              { r.get().ResetNetwork() }

func (r *liveRouter) AppendTracker(tracker adapter.ConnectionTracker) { r.get().AppendTracker(tracker) }

// takeTrackers забирает учёт соединений у маршрутизатора, собранного box.New: при конфиге версии 3 выход выбирает
// policyout, и учитывать соединение должен он — иначе вместо сервера был бы записан сам этот выход. Отдельного способа у
// sing-box нет, поэтому поле ищется по имени; если в новой версии его переименуют, ядро скажет об этом при запуске.
func takeTrackers(r adapter.Router) ([]adapter.ConnectionTracker, error) {
	x, ok := r.(*route.Router)
	if !ok {
		return nil, errors.New("unknown router")
	}
	f := reflect.ValueOf(x).Elem().FieldByName("trackers")
	if !f.IsValid() || f.Type() != reflect.TypeFor[[]adapter.ConnectionTracker]() {
		return nil, errors.New("this version of sing-box is not supported by configs of version 3")
	}
	p := (*[]adapter.ConnectionTracker)(unsafe.Pointer(f.UnsafeAddr()))
	out := *p
	*p = nil
	return out, nil
}

// ---------- DNS ----------

type dnsRef struct{ adapter.DNSRouter }

type liveDNS struct{ cur atomic.Pointer[dnsRef] }

var _ adapter.DNSRouter = (*liveDNS)(nil)

func (r *liveDNS) set(next adapter.DNSRouter) { r.cur.Store(&dnsRef{next}) }
func (r *liveDNS) get() adapter.DNSRouter     { return r.cur.Load().DNSRouter }

func (r *liveDNS) Start(adapter.StartStage, *adapter.Scope) error { return nil }

func (r *liveDNS) Exchange(ctx context.Context, message *dns.Msg, options adapter.DNSQueryOptions) (*dns.Msg, error) {
	return r.get().Exchange(ctx, message, options)
}

func (r *liveDNS) ExchangeAsync(ctx context.Context, message *dns.Msg, options adapter.DNSQueryOptions, callback func(response *dns.Msg, err error)) {
	r.get().ExchangeAsync(ctx, message, options, callback)
}

func (r *liveDNS) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return r.get().Lookup(ctx, domain, options)
}

func (r *liveDNS) ClearCache() { r.get().ClearCache() }
func (r *liveDNS) LookupReverseMapping(ip netip.Addr) (string, bool) {
	return r.get().LookupReverseMapping(ip)
}
func (r *liveDNS) LookupECHPublicName(domain string) string {
	return r.get().LookupECHPublicName(domain)
}
func (r *liveDNS) ResetNetwork() { r.get().ResetNetwork() }

// ---------- выходы, endpoint'ы, DNS-серверы, входы ----------

// В поколении части уже без обёрток. Пока его нет (box ещё собирается), спрашиваем менеджер box и снимаем обёртку сами.

type liveOutbounds struct{ *lookup }

var _ adapter.OutboundManager = (*liveOutbounds)(nil)

func (m *liveOutbounds) Start(adapter.StartStage, *adapter.Scope) error { return nil }

func (m *liveOutbounds) Outbounds() []adapter.Outbound {
	if v := m.view(); v != nil {
		return v.outbounds
	}
	return bareOutbounds(m.live.outbound.Outbounds())
}

func (m *liveOutbounds) Outbound(tag string) (adapter.Outbound, bool) {
	if v := m.view(); v != nil {
		o, ok := v.byTag[tag]
		return o, ok
	}
	o, ok := m.live.outbound.Outbound(tag)
	if !ok {
		return nil, false
	}
	o, _ = bareOutbound(o)
	return o, true
}

func (m *liveOutbounds) Default() adapter.Outbound {
	if v := m.view(); v != nil {
		return v.def
	}
	o, _ := bareOutbound(m.live.outbound.Default())
	return o
}

func (m *liveOutbounds) Create(context.Context, adapter.Router, log.ContextLogger, string, string, any) error {
	return os.ErrInvalid
}

func bareOutbounds(list []adapter.Outbound) []adapter.Outbound {
	out := make([]adapter.Outbound, len(list))
	for i, o := range list {
		out[i], _ = bareOutbound(o)
	}
	return out
}

type liveEndpoints struct{ *lookup }

var _ adapter.EndpointManager = (*liveEndpoints)(nil)

func (m *liveEndpoints) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (m *liveEndpoints) StartEndpoint(adapter.Endpoint) error           { return os.ErrInvalid }

func (m *liveEndpoints) Endpoints() []adapter.Endpoint {
	if v := m.view(); v != nil {
		return v.endpoints
	}
	list := m.live.endpoint.Endpoints()
	out := make([]adapter.Endpoint, len(list))
	for i, e := range list {
		out[i], _ = bareEndpoint(e)
	}
	return out
}

func (m *liveEndpoints) Get(tag string) (adapter.Endpoint, bool) {
	if v := m.view(); v != nil {
		e, ok := v.epByTag[tag]
		return e, ok
	}
	e, ok := m.live.endpoint.Get(tag)
	if !ok {
		return nil, false
	}
	e, _ = bareEndpoint(e)
	return e, true
}

func (m *liveEndpoints) Create(context.Context, adapter.Router, log.ContextLogger, string, string, any) error {
	return os.ErrInvalid
}

type liveTransports struct{ *lookup }

var _ adapter.DNSTransportManager = (*liveTransports)(nil)

func (m *liveTransports) Start(adapter.StartStage, *adapter.Scope) error { return nil }

func (m *liveTransports) Transports() []adapter.DNSTransport {
	if v := m.view(); v != nil {
		return v.transports
	}
	list := m.live.dnsTr.Transports()
	out := make([]adapter.DNSTransport, len(list))
	for i, t := range list {
		out[i], _ = bareTransport(t)
	}
	return out
}

func (m *liveTransports) Transport(tag string) (adapter.DNSTransport, bool) {
	if v := m.view(); v != nil {
		t, ok := v.trByTag[tag]
		return t, ok
	}
	t, ok := m.live.dnsTr.Transport(tag)
	if !ok {
		return nil, false
	}
	t, _ = bareTransport(t)
	return t, true
}

func (m *liveTransports) Default() adapter.DNSTransport {
	if v := m.view(); v != nil {
		return v.defTr
	}
	t := m.live.dnsTr.Default()
	if t == nil {
		return nil
	}
	t, _ = bareTransport(t)
	return t
}

func (m *liveTransports) FakeIP() adapter.FakeIPTransport {
	if v := m.view(); v != nil {
		return v.fakeIP
	}
	return m.live.dnsTr.FakeIP()
}

func (m *liveTransports) Create(context.Context, log.ContextLogger, string, string, any) error {
	return os.ErrInvalid
}

type liveInbounds struct{ *lookup }

var _ adapter.InboundManager = (*liveInbounds)(nil)

func (m *liveInbounds) Start(adapter.StartStage, *adapter.Scope) error { return nil }

func (m *liveInbounds) Inbounds() []adapter.Inbound {
	if v := m.view(); v != nil {
		return v.inbounds
	}
	list := m.live.inbound.Inbounds()
	out := make([]adapter.Inbound, len(list))
	for i, in := range list {
		out[i], _ = bareInbound(in)
	}
	return out
}

func (m *liveInbounds) Get(tag string) (adapter.Inbound, bool) {
	if v := m.view(); v != nil {
		if in, ok := v.inByTag[tag]; ok {
			return in, true
		}
		if e, ok := v.epByTag[tag]; ok {
			return e, true
		}
		return nil, false
	}
	in, ok := m.live.inbound.Get(tag)
	if !ok {
		return nil, false
	}
	in, _ = bareInbound(in)
	return in, true
}

func (m *liveInbounds) Create(context.Context, adapter.Router, log.ContextLogger, string, string, any) error {
	return os.ErrInvalid
}

// ---------- HTTP-клиенты ----------

// Кому держать готовые соединения, sing-box решает по правилам, с которыми запустился (ReferenceManager), и сменить их
// нельзя. Но он спрашивает и менеджер HTTP-клиентов — через него и передаём, на кого ссылаются правила сейчас.
type liveHTTP struct {
	adapter.HTTPClientManager
	live *live
}

var _ adapter.Referrer = (*liveHTTP)(nil)

func (h *liveHTTP) References() (outbounds []string, dnsServers []string) {
	if r, ok := h.HTTPClientManager.(adapter.Referrer); ok {
		outbounds, dnsServers = r.References()
	}
	if v := h.live.view.Load(); v != nil {
		outbounds = append(outbounds[:len(outbounds):len(outbounds)], v.refs.outbounds...)
		dnsServers = append(dnsServers[:len(dnsServers):len(dnsServers)], v.refs.dns...)
	}
	return
}
