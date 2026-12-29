package unicore

// Смена конфига на ходу (Instance.Reload).
//
//  1. Новый конфиг сравнивается с текущим. TUN, API, журнал и прочее, что на ходу не поменять, должно совпадать,
//     иначе RestartError: решать, перезапускаться ли, — делу вызывающего.
//  2. Серверы, группы и DNS-серверы, у которых не изменились ни настройки, ни те, на кого они опираются, остаются
//     теми же объектами вместе со своими соединениями. Остальные создаются и запускаются рядом со старыми.
//  3. Собираются и запускаются новые правила. До этого места ошибка ничего не меняет: работает прежний конфиг.
//  4. Указатель переставляется. Открытые соединения сверяются с новыми правилами: чей путь не изменился —
//     живут дальше, остальные закрываются, и программа переподключается уже по-новому.
//  5. Старые части закрываются чуть позже, чтобы не оборвать тех, кто как раз через них проходит.

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/route"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/json"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/parewes/uniconnect-core/v2/interop/policyout"
)

// RestartError: такое изменение на ходу не применить — нужен новый запуск ядра.
type RestartError struct{ What string }

func (e *RestartError) Error() string { return "restart required: " + e.What }

// Сколько старые части живут после замены: за это время разойдутся соединения, которые она застала на полпути.
var retireAfter = 10 * time.Second

// Когда повторно сверять соединения: те, что в момент замены ещё определяли сайт по старым правилам.
func rematchAt() []time.Duration {
	return []time.Duration{retireAfter / 25, retireAfter / 5, retireAfter * 9 / 10}
}

// node — сервер, группа, DNS-сервер или вход: из чего сделан и на кого опирается.
type node struct {
	spec
	out adapter.Outbound
	ep  adapter.Endpoint
	tr  adapter.DNSTransport
	in  adapter.Inbound
	own *owned // nil — закроется только вместе с ядром
}

func (n *node) start(ctx context.Context, stage adapter.StartStage) error {
	var part adapter.Lifecycle
	switch {
	case n.ep != nil:
		part = n.ep
	case n.out != nil:
		p, ok := n.out.(adapter.Lifecycle)
		if !ok {
			return nil
		}
		part = p
	case n.tr != nil:
		part = n.tr
	default:
		part = n.in
	}
	_, err := n.own.start(ctx, n.key, part, stage)
	return err
}

type spec struct {
	key  string // «o:тег» — серверы, группы и endpoint'ы (имена у них общие), «d:» — DNS, «i:» — входы
	kind byte   // 'o', 'e', 'd', 'i'
	typ  string
	tag  string
	raw  string   // запись конфига в одном и том же виде; у выбора сервера — без самого выбора
	pick string   // выбор сервера (selector): что выбрано по конфигу
	deps []string // ключи тех, на кого опирается
	opts any
}

// plan — разобранный конфиг.
type plan struct {
	options option.Options
	specs   []spec
	fixed   map[string]string // то, что на ходу не меняется, по разделам
	modes   []string          // режимы, на которые ссылаются правила
	refs    references
	policy  bool // конфиг версии 3
}

func newPlan(ctx context.Context, content []byte) (*plan, error) {
	content, policy, err := expand(content)
	if err != nil {
		return nil, err
	}
	options, err := parse(ctx, content)
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	dec := stdjson.NewDecoder(json.NewCommentFilter(bytes.NewReader(content)))
	dec.UseNumber() // большие числа (порты, ключи, счётчики) сравниваются как записаны
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	p := &plan{options: options, modes: clashmode.CalculateModeList(options), policy: policy}
	p.specs = specsOf(options, raw)
	p.refs = referencesOf(options, raw, p.specs)
	p.fixed = fixedOf(raw)
	return p, nil
}

func sub(v any, key string) map[string]any {
	m, _ := v.(map[string]any)
	x, _ := m[key].(map[string]any)
	return x
}

func list(v any, key string) []any {
	m, _ := v.(map[string]any)
	x, _ := m[key].([]any)
	return x
}

func str(v any, key string) string {
	m, _ := v.(map[string]any)
	x, _ := m[key].(string)
	return x
}

func canon(v any) string {
	b, err := stdjson.Marshal(v) // ключи объектов по алфавиту
	if err != nil {
		return ""
	}
	return string(b)
}

func without(m map[string]any, keys ...string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if !slices.Contains(keys, k) {
			out[k] = v
		}
	}
	return out
}

func isGroup(typ string) bool {
	return typ == C.TypeSelector || typ == C.TypeURLTest || typ == "balance"
}

func resolverOf(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return str(v, "server")
}

func specsOf(options option.Options, raw map[string]any) []spec {
	defResolver := resolverOf(sub(raw, "route")["default_domain_resolver"])
	var out []spec
	add := func(kind byte, i int, typ, tag string, opts any, item any) {
		if tag == "" {
			tag = strconv.Itoa(i) // так же называет безымянных sing-box
		}
		m, _ := item.(map[string]any)
		s := spec{key: string(kind) + ":" + tag, kind: kind, typ: typ, tag: tag, opts: opts}
		if kind == 'e' {
			s.key = "o:" + tag
		}
		if typ == C.TypeSelector && kind == 'o' {
			members := list(m, "outbounds")
			if s.pick = str(m, "default"); s.pick == "" && len(members) > 0 {
				s.pick, _ = members[0].(string)
			}
			m = without(m, "default")
		}
		s.raw = canon(m)
		if d := str(m, "detour"); d != "" {
			s.deps = append(s.deps, "o:"+d)
		}
		if d := str(m, "endpoint"); d != "" {
			s.deps = append(s.deps, "o:"+d)
		}
		for _, x := range list(m, "outbounds") { // у xray здесь объекты — это его собственные выходы
			if d, ok := x.(string); ok {
				s.deps = append(s.deps, "o:"+d)
			}
		}
		if kind != 'i' && !isGroup(typ) {
			r := resolverOf(m["domain_resolver"])
			if r == "" {
				r = defResolver
			}
			if r != "" {
				s.deps = append(s.deps, "d:"+r)
			}
		}
		out = append(out, s)
	}
	at := func(l []any, i int) any {
		if i < len(l) {
			return l[i]
		}
		return nil
	}
	servers := list(sub(raw, "dns"), "servers")
	var dnsOptions option.DNSOptions
	if options.DNS != nil {
		dnsOptions = *options.DNS
	}
	for i, o := range dnsOptions.Servers {
		add('d', i, o.Type, o.Tag, o.Options, at(servers, i))
	}
	if len(dnsOptions.Servers) == 0 {
		add('d', 0, C.DNSTypeLocal, "local", &option.LocalDNSServerOptions{}, map[string]any{"type": "local"})
	}
	for i, o := range options.Endpoints {
		add('e', i, o.Type, o.Tag, o.Options, at(list(raw, "endpoints"), i))
	}
	for i, o := range options.Outbounds {
		add('o', i, o.Type, o.Tag, o.Options, at(list(raw, "outbounds"), i))
	}
	if len(options.Outbounds) == 0 && str(sub(raw, "route"), "final") == "" {
		add('o', 0, C.TypeDirect, "direct", &option.DirectOutboundOptions{}, map[string]any{"type": "direct"})
	}
	for i, o := range options.Inbounds {
		add('i', i, o.Type, o.Tag, o.Options, at(list(raw, "inbounds"), i))
	}
	return out
}

// Разделы, которые должны совпасть. Всё, что умеем менять, из сравнения убрано.
func fixedOf(raw map[string]any) map[string]string {
	fixed := map[string]string{}
	for k, v := range raw {
		m, _ := v.(map[string]any)
		switch k {
		case "$schema", "outbounds", "endpoints", "dns", "inbounds":
			continue
		case "route":
			v = without(m, "rules", "rule_set", "final", "find_process", "find_neighbor")
		case "log":
			v = without(m, "level")
		case "experimental":
			m = without(m, "clash_api")
			if api := sub(v, "clash_api"); api != nil {
				m["clash_api"] = without(api, "default_mode")
			}
			v = m
		}
		fixed[k] = canon(v)
	}
	for i, in := range list(raw, "inbounds") {
		if typ := str(in, "type"); !swapInbound(typ) {
			fixed["inbound "+typ+"["+strconv.Itoa(i)+"]"] = canon(in)
		}
	}
	return fixed
}

func referencesOf(options option.Options, raw map[string]any, specs []spec) references {
	var refs references
	seen := map[string]bool{}
	put := func(to *[]string, kind, tag string) {
		if tag != "" && !seen[kind+tag] {
			seen[kind+tag] = true
			*to = append(*to, tag)
		}
	}
	var walk func(rules []any)
	walk = func(rules []any) {
		for _, r := range rules {
			put(&refs.outbounds, "o:", str(r, "outbound"))
			put(&refs.dns, "d:", str(r, "server"))
			walk(list(r, "rules"))
		}
	}
	walk(list(sub(raw, "route"), "rules"))
	walk(list(sub(raw, "dns"), "rules"))
	put(&refs.outbounds, "o:", str(sub(raw, "route"), "final"))
	put(&refs.dns, "d:", str(sub(raw, "dns"), "final"))
	for _, s := range specs {
		for _, d := range s.deps {
			if tag, ok := strings.CutPrefix(d, "d:"); ok {
				put(&refs.dns, "d:", tag)
			}
		}
	}
	return refs
}

// fallback — кто по умолчанию: заданный в конфиге или первый.
func fallback(specs []spec, kind byte, tag string) string {
	if tag != "" {
		return tag
	}
	for _, s := range specs {
		if s.kind == kind {
			return s.tag
		}
	}
	return ""
}

func (v *view) add(n *node) error {
	if v.nodes[n.key] != nil {
		return fmt.Errorf("duplicate tag: %s", n.tag)
	}
	v.nodes[n.key] = n
	switch n.kind {
	case 'o':
		v.outbounds = append(v.outbounds, n.out)
		v.byTag[n.tag] = n.out
	case 'e':
		v.endpoints = append(v.endpoints, n.ep)
		v.epByTag[n.tag] = n.ep
		v.byTag[n.tag] = n.ep
	case 'd':
		v.transports = append(v.transports, n.tr)
		v.trByTag[n.tag] = n.tr
		if f, ok := n.tr.(adapter.FakeIPTransport); ok && n.typ == C.DNSTypeFakeIP {
			v.fakeIP = f
		}
	case 'i':
		v.inbounds = append(v.inbounds, n.in)
		v.inByTag[n.tag] = n.in
	}
	return nil
}

// defaults — выход и DNS для всего, что не попало в правила.
func (v *view) defaults(p *plan) error {
	var final, finalDNS string
	if p.options.Route != nil {
		final = p.options.Route.Final
	}
	if p.options.DNS != nil {
		finalDNS = p.options.DNS.Final
	}
	tag := fallback(p.specs, 'o', final)
	if v.def = v.byTag[tag]; v.def == nil {
		return fmt.Errorf("default outbound not found: %s", tag)
	}
	tag = fallback(p.specs, 'd', finalDNS)
	if v.defTr = v.trByTag[tag]; v.defTr == nil {
		return fmt.Errorf("default DNS server not found: %s", tag)
	}
	if v.defTr.Type() == C.DNSTypeFakeIP {
		return errors.New("default server cannot be fakeip")
	}
	v.refs = p.refs
	return nil
}

// firstView — поколение, собранное самим box.New.
func (l *live) firstView(p *plan) (*view, error) {
	v := newView()
	for _, s := range p.specs {
		n := &node{spec: s}
		ok := false
		switch s.kind {
		case 'o':
			var o adapter.Outbound
			if o, ok = l.outbound.Outbound(s.tag); ok {
				n.out, n.own = bareOutbound(o)
			}
		case 'e':
			var e adapter.Endpoint
			if e, ok = l.endpoint.Get(s.tag); ok {
				n.ep, n.own = bareEndpoint(e)
			}
		case 'd':
			var t adapter.DNSTransport
			if t, ok = l.dnsTr.Transport(s.tag); ok {
				n.tr, n.own = bareTransport(t)
			}
		case 'i':
			var i adapter.Inbound
			if i, ok = l.inbound.Get(s.tag); ok {
				n.in, n.own = bareInbound(i)
			}
		}
		if !ok {
			return nil, fmt.Errorf("%s is missing", s.key)
		}
		if err := v.add(n); err != nil {
			return nil, err
		}
	}
	return v, v.defaults(p)
}

// generation — правила поколения. У первого scope нет: им владеет box.
type generation struct {
	plan     *plan
	router   adapter.Router
	scope    *adapter.Scope
	ruleSets []string
}

func (g *generation) close() {
	if g.scope != nil {
		_ = g.scope.Close()
		return
	}
	for _, tag := range g.ruleSets { // списки первого поколения велики — освобождаем их, не дожидаясь остановки
		if set, ok := g.router.RuleSet(tag); ok {
			_ = set.Close()
		}
	}
}

func ruleSetTags(options option.Options) []string {
	var out []string
	if options.Route != nil {
		for _, s := range options.Route.RuleSet {
			out = append(out, s.Tag...)
		}
	}
	return out
}

// reloader — состояние смены правил у работающего ядра.
type reloader struct {
	access  sync.Mutex
	live    *live
	ctx     context.Context // контекст box с обёртками вместо маршрутизатора, DNS и списков
	reg     service.Registry
	logs    log.Factory
	logger  log.ContextLogger
	gen     *generation
	started bool
	closed  bool

	retiredAccess sync.Mutex
	retired       map[*retirement]struct{}

	follow follower
}

func newReloader(ctx context.Context, l *live, p *plan, logs log.Factory) *reloader {
	reg := service.RegistryFromContext(ctx).Clone() // без перехвата: дальше в копии регистрируются настоящие части
	return &reloader{
		live: l, ctx: service.ContextWithRegistry(ctx, reg), reg: reg, logs: logs, logger: logs.NewLogger("reload"),
		gen:     &generation{plan: p, router: l.router.get(), ruleSets: ruleSetTags(p.options)},
		retired: map[*retirement]struct{}{},
	}
}

func (r *reloader) begin() {
	r.access.Lock()
	r.started = true
	r.access.Unlock()
}

type retirement struct {
	timer *time.Timer
	close func()
}

// Reload применяет новый конфиг, не останавливая ядро: TUN, порты и соединения, которых правка не касается, остаются.
// При любой ошибке продолжает работать прежний конфиг. RestartError — на ходу такое не поменять.
func (i *Instance) Reload(config []byte) error { return i.apply(config, false) }

// Renew — то же, но все подключения к серверам создаются заново, даже если их настройки прежние: сервер завис, и
// раньше тут помогал только перезапуск ядра.
func (i *Instance) Renew(config []byte) error { return i.apply(config, true) }

func (i *Instance) apply(config []byte, renew bool) (err error) {
	r := i.reload
	r.access.Lock()
	defer r.access.Unlock()
	if r.closed || !r.started {
		return errors.New("core is not running")
	}
	if len(config) == 0 {
		return errors.New("empty config")
	}
	p, err := newPlan(r.ctx, config)
	if err != nil {
		return err
	}
	if err := r.restartReason(p); err != nil {
		return err
	}
	if err := prepareNaive(p.options); err != nil {
		return err
	}
	b := &builder{reloader: r, plan: p, old: r.live.view.Load(), renew: renew}
	defer func() {
		if x := recover(); x != nil {
			err = fmt.Errorf("reload: %v", x)
		}
		if err != nil && !b.published {
			b.discard()
		}
	}()
	if err := b.build(); err != nil {
		return err
	}
	if err := b.start(); err != nil {
		return err
	}
	if err := b.swapInbounds(); err != nil {
		return err
	}
	b.publish()
	i.guard.Use(i.policyOf())
	return nil
}

func (r *reloader) restartReason(p *plan) error {
	old := r.gen.plan
	for k, v := range p.fixed {
		if old.fixed[k] != v {
			return &RestartError{k}
		}
	}
	for k := range old.fixed {
		if _, ok := p.fixed[k]; !ok {
			return &RestartError{k}
		}
	}
	if m := service.PtrFromContext[clashmode.Manager](r.ctx); m != nil {
		for _, mode := range p.modes {
			if !slices.ContainsFunc(m.ModeList(), func(x string) bool { return strings.EqualFold(x, mode) }) {
				return &RestartError{"clash mode " + mode}
			}
		}
	}
	fake := func(p *plan) (out string) {
		for _, s := range p.specs {
			if s.kind == 'd' && s.typ == C.DNSTypeFakeIP {
				out += s.key + s.raw
			}
		}
		return
	}
	if fake(old) != fake(p) { // раздачу FakeIP помнят открытые соединения
		return &RestartError{"fakeip"}
	}
	return nil
}

// builder — сборка следующего поколения рядом с работающим.
type builder struct {
	*reloader
	plan      *plan
	old, next *view
	look      *lookup
	fresh     []*node // созданные заново, без входов
	inbounds  []*node // входы, которые надо открыть
	gone      []*node // входы, которые надо закрыть
	gen       *generation
	dns       *dns.Router
	partsCtx  context.Context
	published bool
	renew     bool
}

func (b *builder) withManagers() (context.Context, service.Registry) {
	reg := b.reg.Clone()
	ctx := service.ContextWithRegistry(b.ctx, reg)
	service.MustRegister[adapter.OutboundManager](ctx, &liveOutbounds{b.look})
	service.MustRegister[adapter.EndpointManager](ctx, &liveEndpoints{b.look})
	service.MustRegister[adapter.InboundManager](ctx, &liveInbounds{b.look})
	service.MustRegister[adapter.DNSTransportManager](ctx, &liveTransports{b.look})
	return ctx, reg
}

// renewable — подключение к серверу; «напрямую» зависнуть не может, и его соединения трогать незачем.
func renewable(s spec) bool {
	return s.kind == 'e' || s.kind == 'o' && s.typ != C.TypeDirect && s.typ != C.TypeBlock
}

// changed — кого пересоздавать: новых, изменённых и всех, кто на них опирается.
func (b *builder) changed() map[string]bool {
	now := map[string]bool{}
	for _, s := range b.plan.specs {
		now[s.key] = true
	}
	out := map[string]bool{}
	for _, s := range b.plan.specs {
		n := b.old.nodes[s.key]
		if n == nil || n.kind != s.kind || n.typ != s.typ || n.raw != s.raw || b.renew && renewable(s) {
			out[s.key] = true
		}
	}
	for again := true; again; {
		again = false
		for _, s := range b.plan.specs {
			if out[s.key] {
				continue
			}
			for _, d := range s.deps {
				if out[d] || !now[d] {
					out[s.key], again = true, true
					break
				}
			}
		}
	}
	return out
}

func (b *builder) build() error {
	b.next = newView()
	b.look = &lookup{live: b.live}
	b.look.pending.Store(b.next)
	b.partsCtx, _ = b.withManagers()
	changed := b.changed()
	made := make([]*node, len(b.plan.specs))
	// сначала — кто остаётся: новые могут на них сослаться уже при создании
	for i, s := range b.plan.specs {
		if !changed[s.key] {
			n := *b.old.nodes[s.key]
			n.spec = s
			made[i] = &n
			b.put(&n)
		}
	}
	for i, s := range b.plan.specs {
		if !changed[s.key] {
			continue
		}
		n, err := b.create(s)
		if err != nil {
			return fmt.Errorf("%s[%s]: %w", s.typ, s.tag, err)
		}
		made[i] = n
		if s.kind == 'i' {
			b.inbounds = append(b.inbounds, n)
		} else {
			b.fresh = append(b.fresh, n)
		}
		b.put(n)
	}
	// порядок — как в конфиге: от него зависит, кто «первый», и список серверов в API
	final := newView()
	for _, n := range made {
		if err := final.add(n); err != nil {
			return err
		}
	}
	if err := final.defaults(b.plan); err != nil {
		return err
	}
	b.next = final
	b.look.pending.Store(final)
	for key, n := range b.old.nodes {
		if n.kind == 'i' && (b.next.nodes[key] == nil || changed[key]) {
			b.gone = append(b.gone, n)
		}
	}
	return b.rules()
}

func (b *builder) put(n *node) { _ = b.next.add(n) } // повтор имени найдёт сборка по порядку

func (b *builder) create(s spec) (*node, error) {
	n := &node{spec: s}
	ctx := b.partsCtx
	name := map[byte]string{'o': "outbound/", 'e': "endpoint/", 'd': "dns/", 'i': "inbound/"}[s.kind]
	logger := b.logs.NewLogger(name + s.typ + "[" + s.tag + "]")
	var err error
	switch s.kind {
	case 'd':
		var t adapter.DNSTransport
		if t, err = service.FromContext[adapter.DNSTransportRegistry](ctx).CreateDNSTransport(ctx, logger, s.tag, s.typ, s.opts); err == nil {
			n.tr, n.own = bareTransport(t)
		}
	case 'e':
		var e adapter.Endpoint
		ctx = adapter.WithContext(ctx, &adapter.InboundContext{Outbound: s.tag})
		if e, err = service.FromContext[adapter.EndpointRegistry](ctx).Create(ctx, &b.live.router, logger, s.tag, s.typ, s.opts); err == nil {
			n.ep, n.own = bareEndpoint(e)
		}
	case 'o':
		var o adapter.Outbound
		ctx = adapter.WithContext(ctx, &adapter.InboundContext{Outbound: s.tag})
		if o, err = service.FromContext[adapter.OutboundRegistry](ctx).CreateOutbound(ctx, &b.live.router, logger, s.tag, s.typ, s.opts); err == nil {
			n.out, n.own = bareOutbound(o)
		}
	case 'i':
		var i adapter.Inbound
		if i, err = service.FromContext[adapter.InboundRegistry](ctx).Create(ctx, &b.live.router, logger, s.tag, s.typ, s.opts); err == nil {
			n.in, n.own = bareInbound(i)
		}
	}
	if err != nil {
		return nil, err
	}
	if n.own == nil {
		n.own = &owned{logger: logger}
	}
	return n, nil
}

// rules — маршрутизатор и DNS с новыми правилами, в том же порядке, что в box.New.
func (b *builder) rules() error {
	options := b.plan.options
	var routeOptions option.RouteOptions
	var dnsOptions option.DNSOptions
	if options.Route != nil {
		routeOptions = *options.Route
	}
	if options.DNS != nil {
		dnsOptions = *options.DNS
	}
	ctx, _ := b.withManagers()
	dnsRouter, err := dns.NewRouter(ctx, b.logs, dnsOptions)
	if err != nil {
		return fmt.Errorf("initialize DNS router: %w", err)
	}
	service.MustRegister[adapter.DNSRuleSetUpdateValidator](ctx, dnsRouter)
	router := route.NewRouter(ctx, b.logs, routeOptions, dnsOptions)
	service.MustRegister[adapter.Router](ctx, router)
	b.dns = dnsRouter
	b.gen = &generation{plan: b.plan, router: router, scope: adapter.NewScope(b.ctx, b.logger), ruleSets: ruleSetTags(options)}
	if err := router.Initialize(routeOptions.Rules, routeOptions.RuleSet); err != nil {
		b.closeRuleSets()
		return fmt.Errorf("initialize router: %w", err)
	}
	if t := service.PtrFromContext[trafficcontrol.Manager](b.ctx); t != nil && !b.plan.policy {
		router.AppendTracker(t)
	}
	if err := dnsRouter.Initialize(dnsOptions.Rules); err != nil {
		b.closeRuleSets()
		return fmt.Errorf("initialize DNS router: %w", err)
	}
	if err := router.ValidateRuleActions(); err != nil {
		b.closeRuleSets()
		return fmt.Errorf("initialize router: %w", err)
	}
	return nil
}

// Списки открыты при создании, а закрывать их маршрутизатор берётся только после запуска.
func (b *builder) closeRuleSets() {
	for _, tag := range b.gen.ruleSets {
		if set, ok := b.gen.router.RuleSet(tag); ok {
			_ = set.Close()
		}
	}
}

// sorted — новые серверы (или DNS) так, чтобы каждый шёл после тех, от кого зависит.
func (b *builder) sorted(kinds string) ([]*node, error) {
	var left, out []*node
	for _, n := range b.fresh {
		if strings.IndexByte(kinds, n.kind) >= 0 {
			left = append(left, n)
		}
	}
	waiting := map[string]bool{}
	for _, n := range left {
		waiting[n.key] = true
	}
	for len(left) > 0 {
		var rest []*node
		for _, n := range left {
			var needs []string
			prefix := "o:"
			switch {
			case n.ep != nil:
				needs = n.ep.Dependencies()
			case n.out != nil:
				needs = n.out.Dependencies()
			default:
				needs, prefix = n.tr.Dependencies(), "d:"
			}
			wait := false
			for _, d := range needs {
				if b.next.nodes[prefix+d] == nil {
					return nil, fmt.Errorf("dependency[%s] not found for %s", d, n.key)
				}
				wait = wait || waiting[prefix+d]
			}
			if wait {
				rest = append(rest, n)
				continue
			}
			delete(waiting, n.key)
			out = append(out, n)
		}
		if len(rest) == len(left) {
			return nil, fmt.Errorf("circular dependency: %s", rest[0].key)
		}
		left = rest
	}
	return out, nil
}

func (b *builder) start() error {
	outs, err := b.sorted("oe")
	if err != nil {
		return err
	}
	servers, err := b.sorted("d")
	if err != nil {
		return err
	}
	run := func(nodes []*node, stage adapter.StartStage) error {
		for _, n := range nodes {
			if err := n.start(b.ctx, stage); err != nil {
				return err
			}
		}
		return nil
	}
	router := b.gen.router
	for _, stage := range adapter.ListStartStages {
		var err error
		if stage == adapter.StartStateStart || stage == adapter.StartStatePostStart { // порядок частей — как у box
			if err = run(outs, stage); err == nil {
				err = run(servers, stage)
			}
		} else {
			err = run(servers, stage)
		}
		if err == nil {
			err = b.gen.scope.Start("router", router, stage)
		}
		if err == nil {
			err = b.gen.scope.Start("dns-router", b.dns, stage)
		}
		if err == nil && (stage == adapter.StartStateInitialize || stage == adapter.StartStateStarted) {
			err = run(outs, stage)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func startInbound(ctx context.Context, n *node) error {
	for _, stage := range adapter.ListStartStages {
		if err := n.start(ctx, stage); err != nil {
			_ = n.own.close()
			return err
		}
	}
	return nil
}

// swapInbounds — локальные порты: прежний закрывается, новый открывается (номер порта может быть тем же).
// Уже принятые соединения при этом живут. Не открылся новый — возвращаем прежний.
func (b *builder) swapInbounds() error {
	if len(b.gone) == 0 && len(b.inbounds) == 0 {
		return nil
	}
	for _, n := range b.gone {
		_ = n.own.close()
	}
	var failed error
	for _, n := range b.inbounds {
		if failed = startInbound(b.ctx, n); failed != nil {
			break
		}
	}
	if failed == nil {
		return nil
	}
	for _, n := range b.inbounds {
		_ = n.own.close()
	}
	back := *b.old // новое поколение прежних настроек: закрытый вход заново не открыть
	back.nodes = make(map[string]*node, len(b.old.nodes))
	for k, n := range b.old.nodes {
		back.nodes[k] = n
	}
	for _, n := range b.gone {
		again, err := b.create(n.spec)
		if err == nil {
			err = startInbound(b.ctx, again)
		}
		if err != nil {
			b.logger.Error("reload: restore inbound ", n.tag, ": ", err)
			continue
		}
		back.nodes[n.key] = again
	}
	back.inbounds, back.inByTag = nil, map[string]adapter.Inbound{}
	for _, s := range b.reloader.gen.plan.specs {
		if n := back.nodes[s.key]; n != nil && n.kind == 'i' {
			back.inbounds = append(back.inbounds, n.in)
			back.inByTag[n.tag] = n.in
		}
	}
	b.live.view.Store(&back)
	return failed
}

func (b *builder) discard() {
	if b.gen != nil {
		_ = b.gen.scope.Close()
		b.closeRuleSets()
	}
	for _, n := range slices.Backward(b.fresh) {
		_ = n.own.close()
	}
	for _, n := range b.inbounds {
		_ = n.own.close()
	}
	if b.look != nil {
		b.look.pending.Store(nil)
	}
}

func (b *builder) publish() {
	b.published = true
	r := b.reloader
	history := service.PtrFromContext[urltest.HistoryStorage](r.ctx)
	if history != nil {
		for _, n := range b.fresh { // замер прежнего сервера с тем же именем ничего не говорит о новом
			if old := b.old.nodes[n.key]; old != nil && old.raw != n.raw && !isGroup(n.typ) {
				history.DeleteURLTestHistory(n.tag)
			}
		}
	}
	if l := b.plan.options.Log; l != nil {
		if level, err := log.ParseLevel(l.Level); err == nil && l.Level != "" && level != r.logs.Level() {
			r.logs.SetLevel(level)
		}
	}
	// выбор сервера — до правил: новое правило не должно и на миг увести в прежний выбор
	for _, s := range b.plan.specs {
		if n := b.next.nodes[s.key]; s.pick != "" && n != nil {
			if g, ok := n.out.(*group.Selector); ok && !slices.Contains(b.fresh, n) {
				g.SelectOutbound(s.pick)
			}
		}
	}
	r.live.view.Store(b.next)
	b.look.pending.Store(nil)
	r.live.dns.set(b.dns)
	r.live.router.set(b.gen.router)
	if m := service.PtrFromContext[clashmode.Manager](r.ctx); m != nil {
		mode := "Rule"
		if e := b.plan.options.Experimental; e != nil && e.ClashAPI != nil && e.ClashAPI.DefaultMode != "" {
			mode = e.ClashAPI.DefaultMode
		}
		if m.Mode() != mode {
			m.SetMode(mode)
		}
	}
	old := r.gen
	r.gen = b.gen

	closedPorts := map[string]bool{}
	for _, n := range b.gone {
		closedPorts[n.tag] = true
	}
	r.follow.run(r, closedPorts)
	for _, d := range rematchAt() {
		time.AfterFunc(d, func() { r.follow.run(r, nil) })
	}
	var now, later []*node
	for key, n := range b.old.nodes {
		if x := b.next.nodes[key]; n.kind == 'i' || x != nil && x.own == n.own {
			continue
		}
		// WireGuard и другие туннели: сервер помнит одного собеседника с этим ключом, и старый перебивал бы нового
		if n.kind == 'e' || n.typ == "clash" {
			now = append(now, n)
		} else {
			later = append(later, n)
		}
	}
	shut := func(parts []*node) {
		for _, n := range parts {
			if err := n.own.close(); err != nil {
				r.logger.Debug("reload: close ", n.key, ": ", err)
			}
		}
	}
	shut(now)
	r.retire(func() {
		old.close()
		shut(later)
	})
	if history != nil {
		history.NotifyUpdated() // sing-box пересчитает, кому держать готовые соединения
	}
	r.logger.Info("config applied without restart: ", len(b.fresh), " new, ", len(now)+len(later), " closed, ",
		len(b.next.nodes)-len(b.fresh)-len(b.inbounds), " kept")
}

func (r *reloader) retire(f func()) {
	x := &retirement{}
	x.close = sync.OnceFunc(func() {
		defer func() { _ = recover() }()
		f()
		r.retiredAccess.Lock()
		delete(r.retired, x)
		r.retiredAccess.Unlock()
	})
	r.retiredAccess.Lock()
	r.retired[x] = struct{}{}
	x.timer = time.AfterFunc(retireAfter, func() { x.close(); ReleaseMemory() })
	r.retiredAccess.Unlock()
}

// stop — до остановки box: больше ничего не меняется, входы, открытые на ходу, закрыты.
func (r *reloader) stop() {
	r.access.Lock()
	defer r.access.Unlock()
	r.closed = true
	r.follow.stop()
	if v := r.live.view.Load(); v != nil {
		for _, n := range v.nodes {
			if n.kind == 'i' && n.own != nil {
				_ = n.own.close()
			}
		}
	}
}

// finish — после остановки box: закрыть то, чем box не владеет.
func (r *reloader) finish() {
	r.retiredAccess.Lock()
	pending := make([]*retirement, 0, len(r.retired))
	for x := range r.retired {
		x.timer.Stop()
		pending = append(pending, x)
	}
	r.retiredAccess.Unlock()
	for _, x := range pending {
		x.close()
	}
	if r.gen != nil && r.gen.scope != nil {
		_ = r.gen.scope.Close()
	}
	if v := r.live.view.Load(); v != nil {
		for _, n := range v.nodes {
			_ = n.own.close()
		}
	}
}

// ---------- открытые соединения ----------

// follower сверяет открытые соединения с текущими правилами и помнит, к каким новым группам их привязал:
// без привязки смена сервера в группе не оборвала бы соединение, оставшееся на прежнем сервере.
type follower struct {
	access   sync.Mutex
	attached map[uuid.UUID]map[adapter.Outbound]func()
	sweep    *time.Timer
	stopped  bool
}

func (f *follower) stop() {
	f.access.Lock()
	defer f.access.Unlock()
	f.stopped = true
	if f.sweep != nil {
		f.sweep.Stop()
	}
}

func (f *follower) run(r *reloader, closedPorts map[string]bool) {
	f.access.Lock()
	defer f.access.Unlock()
	if f.stopped {
		return
	}
	traffic := service.PtrFromContext[trafficcontrol.Manager](r.ctx)
	if traffic == nil { // соединения никто не ведёт (нет Clash API): надёжнее закрыть все, чем оставить на старом пути
		if closedPorts != nil {
			if m := service.FromContext[adapter.ConnectionManager](r.ctx); m != nil {
				m.CloseAll()
			}
		}
		return
	}
	router, v := r.live.router.get(), r.live.view.Load()
	var moved int
	for _, c := range traffic.Connections() {
		tracker := traffic.Connection(c.ID)
		if tracker == nil {
			continue
		}
		chain, ok := decide(router.Rules(), v, c.Metadata)
		was := c.Metadata.OutboundChain
		if ok = ok && len(was) > 0 && chain[len(chain)-1] == was[len(was)-1]; ok && closedPorts[c.Metadata.Inbound] {
			ok = isLoopback(c.Metadata.Source.Addr) // порт больше не для чужих устройств
		}
		if !ok {
			moved++
			_ = tracker.Close()
			continue
		}
		for _, o := range chain {
			g, isGroup := o.(adapter.OutboundGroup)
			if !isGroup || slices.Contains(was, o) || f.attached[c.ID][o] != nil {
				continue
			}
			if f.attached == nil {
				f.attached = map[uuid.UUID]map[adapter.Outbound]func(){}
			}
			if f.attached[c.ID] == nil {
				f.attached[c.ID] = map[adapter.Outbound]func(){}
			}
			f.attached[c.ID][o] = g.AttachConnection(tracker)
		}
	}
	if moved > 0 {
		r.logger.Info("closed ", moved, " connections whose route has changed")
	}
	f.clean(traffic)
}

// под access: забыть закрывшиеся соединения
func (f *follower) clean(traffic *trafficcontrol.Manager) {
	for id, groups := range f.attached {
		if traffic.Connection(id) == nil {
			for _, detach := range groups {
				detach()
			}
			delete(f.attached, id)
		}
	}
	if f.sweep != nil {
		f.sweep.Stop()
		f.sweep = nil
	}
	if len(f.attached) > 0 && !f.stopped {
		f.sweep = time.AfterFunc(time.Minute, func() {
			f.access.Lock()
			defer f.access.Unlock()
			if !f.stopped {
				f.clean(traffic)
			}
		})
	}
}

func isLoopback(a netip.Addr) bool { return a.Unmap().IsLoopback() }

// decide — куда пошло бы это соединение по нынешним правилам. false — никуда либо по тому, что о нём известно,
// не решить: такое закрывается, программа откроет новое, и его проверят целиком.
func decide(rules []adapter.Rule, v *view, md adapter.InboundContext) ([]adapter.Outbound, bool) {
	md.RouteRule, md.RouteOutbound, md.OutboundChain = "", "", nil
	if md.RouteOriginalDestination.IsValid() {
		md.Destination = md.RouteOriginalDestination
	}
	for _, rule := range rules {
		md.ResetRuleCache()
		if !rule.Match(&md) {
			continue
		}
		switch action := rule.Action().(type) {
		case *R.RuleActionRoute:
			return chainOf(v.byTag[action.Outbound], &md)
		case *R.RuleActionBypass:
			if action.Outbound != "" {
				return chainOf(v.byTag[action.Outbound], &md)
			}
		case *R.RuleActionReject, *R.RuleActionHijackDNS:
			return nil, false
		case *R.RuleActionSniff: // сайт у этого соединения не определяли, а теперь от него зависит путь
			if md.Network != N.NetworkICMP && md.Protocol == "" && md.SniffError == nil && !sniff.Skip(&md) {
				return nil, false
			}
		case *R.RuleActionResolve:
			if md.Destination.IsDomain() && len(md.DestinationAddresses) == 0 {
				return nil, false
			}
		}
	}
	return chainOf(v.def, &md)
}

func chainOf(o adapter.Outbound, md *adapter.InboundContext) ([]adapter.Outbound, bool) {
	network := md.Network
	if p, ok := o.(*policyout.Outbound); ok { // конфиг версии 3: сам этот выход в цепочку не входит
		if o = p.Next(md); o == nil {
			return nil, false
		}
	}
	var chain []adapter.Outbound
	for o != nil {
		chain = append(chain, o)
		g, ok := o.(adapter.OutboundGroup)
		if !ok {
			return chain, slices.Contains(o.Network(), network)
		}
		o = g.Selected(network)
	}
	return nil, false
}
