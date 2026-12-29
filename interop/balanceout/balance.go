// Package balanceout — группа «balance»: все участники работают одновременно.
//
// Соединения раскладываются по живым участникам (рандеву-хеш по адресу назначения: один сайт
// держится одного участника, разные сайты — на разных). Если участник перестал отвечать или
// соединение через него не открылось, он выпадает из раскладки, а его сайты переходят к остальным;
// вернётся — получит их обратно. Живость — по той же истории URL-тестов, что у urltest.
package balanceout

import (
	"context"
	"hash/fnv"
	"io"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/protocol/group"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const Type = "balance"

type Options struct {
	Outbounds   []string           `json:"outbounds"`
	URL         string             `json:"url,omitempty"`
	Interval    badoption.Duration `json:"interval,omitempty"`
	IdleTimeout badoption.Duration `json:"idle_timeout,omitempty"`
	Strategy    string             `json:"strategy,omitempty"` // consistent-hashing (по умолчанию) | round-robin
}

func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, Type, New)
}

// Группой в смысле sing-box (OutboundGroup) «balance» намеренно не является: группу маршрутизатор
// разворачивает сам через Selected(), не зная адреса назначения, — а раскладывать нужно по соединениям.
// Поэтому для маршрутизатора это обычный выход, а выбор участника — в DialContext / ListenPacket.
var _ adapter.Referrer = (*Balance)(nil)

type Balance struct {
	outbound.Adapter
	ctx         context.Context
	manager     adapter.OutboundManager
	logger      log.ContextLogger
	tags        []string
	link        string
	interval    time.Duration
	idleTimeout time.Duration
	roundRobin  bool
	history     *urltest.HistoryStorage

	members  []adapter.Outbound
	rr       atomic.Uint64
	last     atomic.Pointer[string]
	active   atomic.Int64 // unix-нано последнего использования
	checking atomic.Bool
	access   sync.Mutex
	ticker   *time.Ticker
	closed   chan struct{}
	started  atomic.Bool
}

func New(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, o Options) (adapter.Outbound, error) {
	if len(o.Outbounds) == 0 {
		return nil, E.New("missing tags")
	}
	seen := map[string]bool{}
	for _, t := range o.Outbounds {
		if seen[t] {
			return nil, E.New("duplicate tag: ", t)
		}
		seen[t] = true
	}
	b := &Balance{
		Adapter:     outbound.NewAdapter(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, o.Outbounds),
		ctx:         ctx,
		manager:     service.FromContext[adapter.OutboundManager](ctx),
		logger:      logger,
		tags:        o.Outbounds,
		link:        o.URL,
		interval:    time.Duration(o.Interval),
		idleTimeout: time.Duration(o.IdleTimeout),
		roundRobin:  o.Strategy == "round-robin",
		closed:      make(chan struct{}),
	}
	if b.interval <= 0 {
		b.interval = C.DefaultURLTestInterval
	}
	if b.idleTimeout <= 0 {
		b.idleTimeout = C.DefaultURLTestIdleTimeout
	}
	if b.interval > b.idleTimeout {
		return nil, E.New("interval must be less or equal than idle_timeout")
	}
	b.history = service.PtrFromContext[urltest.HistoryStorage](ctx)
	if b.history == nil {
		b.history = urltest.NewHistoryStorage()
	}
	return b, nil
}

func (b *Balance) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		for i, t := range b.tags {
			d, ok := b.manager.Outbound(t)
			if !ok {
				return E.New("outbound ", i, " not found: ", t)
			}
			b.members = append(b.members, d)
		}
	case adapter.StartStateStarted:
		b.started.Store(true)
		b.active.Store(time.Now().UnixNano())
		go b.check(false)
		scope.Add(b.close)
	}
	return nil
}

func (b *Balance) close() error {
	b.access.Lock()
	defer b.access.Unlock()
	select {
	case <-b.closed:
		return nil
	default:
	}
	close(b.closed)
	if b.ticker != nil {
		b.ticker.Stop()
		b.ticker = nil
	}
	return nil
}

// touch: группа в деле — проверяем участников раз в interval, пока не простаивает idle_timeout.
func (b *Balance) touch() {
	if !b.started.Load() {
		return
	}
	b.active.Store(time.Now().UnixNano())
	b.access.Lock()
	defer b.access.Unlock()
	select {
	case <-b.closed:
		return
	default:
	}
	if b.ticker != nil {
		return
	}
	t := time.NewTicker(b.interval)
	b.ticker = t
	go func() {
		for {
			select {
			case <-b.closed:
				return
			case <-t.C:
			}
			if time.Since(time.Unix(0, b.active.Load())) > b.idleTimeout {
				b.access.Lock()
				if b.ticker == t {
					t.Stop()
					b.ticker = nil
				}
				b.access.Unlock()
				return
			}
			b.check(false)
		}
	}()
}

func (b *Balance) check(force bool) {
	if b.checking.Swap(true) {
		return
	}
	defer b.checking.Store(false)
	group.URLTestOutbounds(b.ctx, b.manager, b.history, b.logger, b.members, b.link, b.interval, force)
}

func (b *Balance) alive(network string) []adapter.Outbound {
	var out []adapter.Outbound
	for _, d := range b.members {
		if !contains(d.Network(), network) {
			continue
		}
		if b.history.LoadURLTestHistory(group.RealTag(d, network)) != nil {
			out = append(out, d)
		}
	}
	return out
}

// order — в каком порядке пробовать участников для этого назначения.
func (b *Balance) order(network string, dest M.Socksaddr) []adapter.Outbound {
	live := b.alive(network)
	var rest []adapter.Outbound
	for _, d := range b.members {
		if contains(d.Network(), network) && !has(live, d) {
			rest = append(rest, d)
		}
	}
	if len(live) == 0 { // замеров ещё нет (первые секунды): по порядку, неудачные выпадут сами
		return rest
	}
	if b.roundRobin {
		n := int(b.rr.Add(1) % uint64(len(live)))
		live = append(live[n:], live[:n]...)
	} else {
		key := dest.AddrString()
		if dest.IsFqdn() {
			key = dest.Fqdn
		}
		sort.SliceStable(live, func(i, j int) bool { return score(key, live[i].Tag()) > score(key, live[j].Tag()) })
	}
	return append(live, rest...)
}

func score(key, tag string) uint64 {
	h := fnv.New64a()
	_, _ = io.WriteString(h, key)
	_, _ = io.WriteString(h, "\x00")
	_, _ = io.WriteString(h, tag)
	return h.Sum64()
}

func (b *Balance) fail(d adapter.Outbound, network string, err error) {
	if E.IsClosedOrCanceled(err) {
		return
	}
	b.history.DeleteURLTestHistory(group.RealTag(d, network))
	go b.check(true)
}

func (b *Balance) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	b.touch()
	nw := N.NetworkName(network)
	var last error = E.New("missing supported outbound")
	for _, d := range b.order(nw, dest) {
		conn, err := d.DialContext(ctx, network, dest)
		if err == nil {
			t := d.Tag()
			b.last.Store(&t)
			return conn, nil
		}
		last = err
		b.logger.ErrorContext(ctx, "balance: ", d.Tag(), ": ", err)
		b.fail(d, nw, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last
}

func (b *Balance) ListenPacket(ctx context.Context, dest M.Socksaddr) (net.PacketConn, error) {
	b.touch()
	var last error = E.New("missing supported outbound")
	for _, d := range b.order(N.NetworkUDP, dest) {
		conn, err := d.ListenPacket(ctx, dest)
		if err == nil {
			t := d.Tag()
			b.last.Store(&t)
			return conn, nil
		}
		last = err
		b.logger.ErrorContext(ctx, "balance: ", d.Tag(), ": ", err)
		b.fail(d, N.NetworkUDP, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last
}

// Members — участники группы.
func (b *Balance) Members() []string { return b.tags }

func (b *Balance) References() ([]string, []string) { return b.tags, nil }

// URLTest — проверка по запросу API (/proxies/<tag>/delay, /group/<tag>/delay).
func (b *Balance) URLTest(ctx context.Context) (map[string]uint16, error) {
	return group.URLTestOutbounds(ctx, b.manager, b.history, b.logger, b.members, b.link, b.interval, true), nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func has(l []adapter.Outbound, d adapter.Outbound) bool {
	for _, x := range l {
		if x == d {
			return true
		}
	}
	return false
}
