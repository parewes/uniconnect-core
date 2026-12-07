// Package xrayout — исходящий sing-box типа "xray": внутри работает Xray-core (как библиотека, в том же процессе).
// Так в одном ядре есть и всё из sing-box (TUN, правила, Hysteria v1/v2, TUIC, AnyTLS…), и всё из Xray
// (XHTTP, REALITY, балансировщики из JSON-подписок), без второго процесса и локального моста.
package xrayout

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	xbuf "github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	xudpproto "github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"
	xudp "github.com/xtls/xray-core/transport/internet/udp"
)

const Type = "xray"

// Options — что лежит в исходящем {"type":"xray", ...} конфига sing-box.
type Options struct {
	// Исходящие Xray как в его собственном конфиге: один сервер или узлы балансировщика
	Outbounds []json.RawMessage `json:"outbounds"`
	// Балансировщик Xray ("авто" из JSON-подписок): selector, strategy, fallbackTag
	Balancer json.RawMessage `json:"balancer,omitempty"`
	// observatory / burstObservatory — как в конфиге Xray
	Observatory      json.RawMessage `json:"observatory,omitempty"`
	BurstObservatory json.RawMessage `json:"burstObservatory,omitempty"`
	// Уровень журнала Xray: debug | info | warning | error | none
	LogLevel string `json:"log_level,omitempty"`
}

func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, Type, New)
}

var _ adapter.Outbound = (*Outbound)(nil)

type Outbound struct {
	outbound.Adapter
	logger   log.ContextLogger
	config   []byte
	cfgObj   map[string]any // same config as a tree, for pinning certificates before the first start
	pins     []pinTask      // TLS outbounds that had "allowInsecure": true
	dialer   N.Dialer
	network  adapter.NetworkManager
	access   sync.Mutex
	instance *core.Instance
	dispatch routing.Dispatcher
	started  bool // sing-box дошёл до запуска: можно поднимать Xray по первому соединению
	closed   bool
}

func New(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	cfgObj, pins, err := buildConfig(options)
	if err != nil {
		return nil, err
	}
	cfg, err := stdjson.Marshal(cfgObj)
	if err != nil {
		return nil, err
	}
	var pinDialer N.Dialer
	if len(pins) > 0 {
		if pinDialer, err = dialer.New(ctx, option.DialerOptions{}, true); err != nil {
			return nil, err
		}
	}
	// конфиг проверяем сразу, чтобы «check» и запуск падали с понятной ошибкой, а не при первом соединении
	if _, err := serial.LoadJSONConfig(bytes.NewReader(cfg)); err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter: outbound.NewAdapter(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		logger:  logger,
		config:  cfg,
		cfgObj:  cfgObj,
		pins:    pins,
		dialer:  pinDialer,
		network: service.FromContext[adapter.NetworkManager](ctx),
	}, nil
}

// Конфиг Xray без входящих: соединения приходят через core.Dial, всё отправляется в сервер или балансировщик.
func buildConfig(o Options) (map[string]any, []pinTask, error) {
	if len(o.Outbounds) == 0 {
		return nil, nil, os.ErrInvalid
	}
	var pins []pinTask
	type obj = map[string]any
	var outs []any
	firstTag := ""
	for i, raw := range o.Outbounds {
		var m obj
		if err := stdjson.Unmarshal(raw, &m); err != nil {
			return nil, nil, err
		}
		flatten(m)
		if p, ok := dropAllowInsecure(m); ok {
			pins = append(pins, p)
		}
		if t, _ := m["tag"].(string); t == "" {
			m["tag"] = "node" + string(rune('0'+i%10))
		}
		if i == 0 {
			firstTag, _ = m["tag"].(string)
		}
		outs = append(outs, m)
	}
	level := o.LogLevel
	if level == "" {
		level = "error" // «Xray started» и прочие warning при каждом запуске только засоряют лог
	}
	rule := obj{"type": "field", "network": "tcp,udp"}
	routingObj := obj{"rules": []any{rule}}
	if len(o.Balancer) > 0 {
		var b obj
		if err := stdjson.Unmarshal(o.Balancer, &b); err != nil {
			return nil, nil, err
		}
		if _, ok := b["tag"]; !ok {
			b["tag"] = "auto"
		}
		routingObj["balancers"] = []any{b}
		rule["balancerTag"] = b["tag"]
	} else {
		rule["outboundTag"] = firstTag
	}
	cfg := obj{
		"log":       obj{"loglevel": level, "access": "none"},
		"outbounds": outs,
		"routing":   routingObj,
	}
	if len(o.Observatory) > 0 {
		cfg["observatory"] = stdjson.RawMessage(o.Observatory)
	}
	if len(o.BurstObservatory) > 0 {
		cfg["burstObservatory"] = stdjson.RawMessage(o.BurstObservatory)
	}
	return cfg, pins, nil
}

// Новые версии Xray принимают только «плоский» формат: settings.address/port/id. Многие панели и подписки
// (3x-ui, Marzban, старые JSON-конфиги) отдают прежний settings.vnext[0].users[0] или settings.servers[0] — переводим.
func flatten(o map[string]any) {
	proto, _ := o["protocol"].(string)
	switch proto {
	case "vless", "vmess", "trojan", "shadowsocks":
	default:
		return
	}
	st, _ := o["settings"].(map[string]any)
	if st == nil {
		return
	}
	pick := func(key string) map[string]any {
		if arr, ok := st[key].([]any); ok && len(arr) > 0 {
			if m, ok := arr[0].(map[string]any); ok {
				return m
			}
		}
		return nil
	}
	if v := pick("vnext"); v != nil {
		delete(st, "vnext")
		for _, k := range []string{"address", "port"} {
			if x, ok := v[k]; ok {
				st[k] = x
			}
		}
		if users, ok := v["users"].([]any); ok && len(users) > 0 {
			if u, ok := users[0].(map[string]any); ok {
				for k, x := range u {
					if k == "alterId" {
						continue
					}
					st[k] = x
				}
			}
		}
	} else if v := pick("servers"); v != nil {
		delete(st, "servers")
		for k, x := range v {
			st[k] = x
		}
	}
}

// Сокеты Xray — к реальному адаптеру (как у sing-box с auto_detect_interface), иначе трафик к серверу
// вернётся в собственный TUN и зациклится. Хук у Xray глобальный, поэтому ставим один раз на процесс.
var (
	hookOnce sync.Once
	hookMu   sync.RWMutex
	hookFn   func(network, address string, c syscall.RawConn) error
)

func setInterfaceHook(nm adapter.NetworkManager) {
	if nm == nil {
		return
	}
	fn := nm.AutoDetectInterfaceFunc()
	if fn == nil {
		return
	}
	hookMu.Lock()
	hookFn = func(network, address string, c syscall.RawConn) error { return fn(network, address, c) }
	hookMu.Unlock()
	hookOnce.Do(func() {
		ctl := func(network, address string, c syscall.RawConn) error {
			hookMu.RLock()
			f := hookFn
			hookMu.RUnlock()
			if f == nil {
				return nil
			}
			return f(network, address, c)
		}
		_ = internet.RegisterDialerController(ctl)
		_ = internet.RegisterListenerController(ctl)
	})
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	setInterfaceHook(h.network)
	h.access.Lock()
	h.started = true
	h.access.Unlock()
	scope.Add(func() error {
		h.access.Lock()
		defer h.access.Unlock()
		h.closed = true
		if h.instance == nil {
			return nil
		}
		err := h.instance.Close()
		h.instance, h.dispatch = nil, nil
		return err
	})
	return nil
}

// current отдаёт экземпляр Xray и запускает его при первом соединении.
// В подписке бывает много XHTTP-серверов и групп «авто»; держать запущенным
// Xray для каждого (с балансировщиком и пингами) незачем — работает только выбранный.
func (h *Outbound) current() (*core.Instance, routing.Dispatcher, error) {
	h.access.Lock()
	defer h.access.Unlock()
	if h.closed || !h.started {
		return nil, nil, os.ErrClosed
	}
	if h.instance != nil && h.dispatch != nil {
		return h.instance, h.dispatch, nil
	}
	raw := h.config
	if len(h.pins) > 0 {
		raw = h.pinnedConfig()
	}
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, err
	}
	instance, err := core.New(cfg)
	if err != nil {
		return nil, nil, err
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		return nil, nil, err
	}
	d, _ := instance.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	if d == nil {
		_ = instance.Close()
		return nil, nil, os.ErrInvalid
	}
	h.instance, h.dispatch = instance, d
	h.logger.Info("Xray started for ", h.Tag())
	return instance, d, nil
}

func toDest(network string, d M.Socksaddr) xnet.Destination {
	var addr xnet.Address
	if d.IsFqdn() {
		addr = xnet.DomainAddress(d.Fqdn)
	} else {
		addr = xnet.IPAddress(d.Addr.AsSlice())
	}
	if network == N.NetworkUDP {
		return xnet.UDPDestination(addr, xnet.Port(d.Port))
	}
	return xnet.TCPDestination(addr, xnet.Port(d.Port))
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	instance, _, err := h.current()
	if err != nil {
		return nil, err
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return core.Dial(ctx, instance, toDest(N.NetworkTCP, destination))
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		pc, err := h.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return &boundPacket{packetConn: pc.(*packetConn), dest: destination}, nil
	}
	return nil, N.ErrUnknownNetwork
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	instance, dispatcher, err := h.current()
	if err != nil {
		return nil, err
	}
	_ = instance
	c := &packetConn{cache: make(chan *xudpproto.Packet, 64), closed: make(chan struct{})}
	c.ctx, c.cancel = context.WithCancel(context.WithValue(ctx, core.XrayKey(1), instance)) // тот же ключ, что у core.Dial: диспетчер Xray находит свой экземпляр
	c.dispatcher = xudp.NewDispatcher(dispatcher, c.callback)
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return c, nil
}

/* ---------- UDP через Xray: адреса назначения могут быть доменами ---------- */

type packetConn struct {
	ctx        context.Context
	cancel     context.CancelFunc
	dispatcher *xudp.Dispatcher
	cache      chan *xudpproto.Packet
	closeOnce  sync.Once
	closed     chan struct{}
	deadline   sync.Mutex
	readTimer  *time.Timer
	readDead   chan struct{}
}

func (c *packetConn) callback(_ context.Context, p *xudpproto.Packet) {
	select {
	case <-c.closed:
		p.Payload.Release()
	case c.cache <- p:
	default:
		p.Payload.Release() // как в Xray: переполнение — пакет теряется, а не блокирует ядро
	}
}

func (c *packetConn) readDeadline() chan struct{} {
	c.deadline.Lock()
	defer c.deadline.Unlock()
	return c.readDead
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pk := <-c.cache:
		n := copy(p, pk.Payload.Bytes())
		src := pk.Source
		pk.Payload.Release()
		var addr M.Socksaddr
		if src.Address.Family().IsDomain() {
			addr = M.Socksaddr{Fqdn: src.Address.Domain(), Port: uint16(src.Port)}
		} else {
			addr = M.SocksaddrFrom(M.AddrFromIP(src.Address.IP()), uint16(src.Port))
		}
		if addr.IsFqdn() { // у домена нет UDPAddr: пустой адрес отправителя, и ответ терялся
			return n, addr, nil
		}
		return n, addr.UDPAddr(), nil
	case <-c.closed:
		return 0, nil, io.EOF
	case <-c.readDeadline():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	dest := M.SocksaddrFromNet(addr)
	if sa, ok := addr.(M.Socksaddr); ok {
		dest = sa
	}
	b := xbuf.New()
	n := copy(b.Extend(xbuf.Size), p)
	b.Resize(0, int32(n))
	d := toDest(N.NetworkUDP, dest)
	b.UDP = &d
	c.dispatcher.Dispatch(c.ctx, d, b)
	return n, nil
}

func (c *packetConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.cancel()
		c.dispatcher.RemoveRay()
	})
	return nil
}

func (c *packetConn) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4zero} }
func (c *packetConn) SetDeadline(t time.Time) error      { return c.SetReadDeadline(t) }
func (c *packetConn) SetWriteDeadline(_ time.Time) error { return nil }
func (c *packetConn) SetReadDeadline(t time.Time) error {
	c.deadline.Lock()
	defer c.deadline.Unlock()
	if c.readTimer != nil {
		c.readTimer.Stop()
		c.readTimer = nil
	}
	if t.IsZero() {
		c.readDead = nil
		return nil
	}
	ch := make(chan struct{})
	c.readDead = ch
	d := time.Until(t)
	if d <= 0 {
		close(ch)
		return nil
	}
	c.readTimer = time.AfterFunc(d, func() { close(ch) })
	return nil
}

// UDP-«соединение» к одному адресу (DialContext с network=udp)
type boundPacket struct {
	*packetConn
	dest M.Socksaddr
}

func (b *boundPacket) Read(p []byte) (int, error) {
	n, _, err := b.ReadFrom(p)
	return n, err
}
func (b *boundPacket) Write(p []byte) (int, error) { return b.WriteTo(p, b.dest) }
func (b *boundPacket) RemoteAddr() net.Addr        { return b.dest }

// Version of the embedded Xray-core.
func Version() string { return "Xray " + core.Version() }
