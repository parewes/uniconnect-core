// Package clashout — исходящий sing-box типа "clash": внутри прокси mihomo (Clash.Meta), собранный прямо из
// записи подписки Clash ({name, type, server, port, …}). Так в одном ядре работают протоколы и тонкости Clash:
// AmneziaWG (wireguard + amnezia-wg-option), Snell, SSR, Mieru, SSH, Hysteria/Hysteria2/TUIC в варианте mihomo и т. д.
package clashout

import (
	"context"
	stdjson "encoding/json"
	"net"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	madapter "github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
)

const Type = "clash"

type Options struct {
	// Запись прокси в формате Clash/mihomo, как в разделе proxies: подписки
	Proxy json.RawMessage `json:"proxy"`
}

func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, Type, New)
}

var _ adapter.Outbound = (*Outbound)(nil)

type Outbound struct {
	outbound.Adapter
	ctx       context.Context
	logger    log.ContextLogger
	proxy     C.Proxy
	dnsRouter adapter.DNSRouter
	network   adapter.NetworkManager
}

func New(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	var mapping map[string]any
	if err := stdjson.Unmarshal(options.Proxy, &mapping); err != nil {
		return nil, err
	}
	if _, ok := mapping["name"]; !ok {
		mapping["name"] = tag
	}
	proxy, err := madapter.ParseProxy(mapping)
	if err != nil {
		return nil, err
	}
	networks := []string{N.NetworkTCP}
	if proxy.SupportUDP() {
		networks = append(networks, N.NetworkUDP)
	}
	return &Outbound{
		Adapter:   outbound.NewAdapter(Type, tag, networks, nil),
		ctx:       ctx,
		logger:    logger,
		proxy:     proxy,
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
		network:   service.FromContext[adapter.NetworkManager](ctx),
	}, nil
}

// Сокеты mihomo — к реальному адаптеру, как у sing-box: иначе трафик к серверу вернётся в собственный TUN.
var ifaceOnce sync.Once

func watchInterface(nm adapter.NetworkManager) {
	if nm == nil || !nm.AutoDetectInterface() {
		return
	}
	mon := nm.InterfaceMonitor()
	if mon == nil {
		return
	}
	set := func() {
		if d := mon.DefaultInterface(); d != nil {
			dialer.DefaultInterface.Store(d.Name)
		}
	}
	ifaceOnce.Do(func() {
		set()
		mon.RegisterCallback(func(_ *control.Interface, _ int) { set() })
	})
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	watchInterface(h.network)
	if err := useCoreResolver(h.ctx, h.dnsRouter); err != nil {
		return err
	}
	scope.Add(func() error { return h.proxy.Close() })
	return nil
}

func meta(network C.NetWork, d M.Socksaddr) *C.Metadata {
	m := &C.Metadata{NetWork: network, Type: C.INNER, DstPort: d.Port}
	if d.IsFqdn() {
		m.Host = d.Fqdn
	} else {
		m.DstIP = d.Addr.Unmap()
	}
	return m
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		dest, err := h.resolveIfL3(ctx, destination)
		if err != nil {
			return nil, err
		}
		return h.proxy.DialContext(ctx, meta(C.TCP, dest))
	case N.NetworkUDP:
		pc, err := h.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return &boundPacket{PacketConn: pc, dest: destination}, nil
	}
	return nil, N.ErrUnknownNetwork
}

// Протоколы уровня IP (WireGuard/AmneziaWG, OpenVPN, MASQUE, Tailscale…) ходят по адресам, а не по именам:
// своего DNS у mihomo внутри ядра нет, поэтому имя разрешаем DNS-ом sing-box (с его правилами и FakeIP).
func (h *Outbound) resolveIfL3(ctx context.Context, dest M.Socksaddr) (M.Socksaddr, error) {
	if !dest.IsFqdn() || h.dnsRouter == nil {
		return dest, nil
	}
	switch h.proxy.Type() {
	case C.WireGuard, C.OpenVPN, C.Masque, C.Tailscale, C.ZeroTier, C.EasyTier:
	default:
		return dest, nil
	}
	addrs, err := h.dnsRouter.Lookup(ctx, dest.Fqdn, adapter.DNSQueryOptions{})
	if err != nil {
		return dest, err
	}
	if len(addrs) == 0 {
		return dest, E.New("no address for ", dest.Fqdn)
	}
	return M.SocksaddrFrom(addrs[0], dest.Port), nil
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	c := &packetConn{resolve: func(domain string) (netip.Addr, error) {
		if h.dnsRouter == nil {
			return netip.Addr{}, E.New("no DNS for ", domain)
		}
		addrs, err := h.dnsRouter.Lookup(ctx, domain, adapter.DNSQueryOptions{})
		if err != nil {
			return netip.Addr{}, err
		}
		if len(addrs) == 0 {
			return netip.Addr{}, E.New("no address for ", domain)
		}
		return addrs[0], nil
	}}
	dest := destination
	if dest.IsFqdn() { // UDP в mihomo — по IP
		addr, err := c.lookup(dest)
		if err != nil {
			return nil, err
		}
		dest = M.SocksaddrFrom(addr.Addr(), addr.Port())
	}
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	pc, err := h.proxy.ListenPacketContext(ctx, meta(C.UDP, dest))
	if err != nil {
		return nil, err
	}
	c.PacketConn = pc
	return c, nil
}

// sing-box шлёт каждый пакет на тот адрес, что просил клиент, — в том числе на доменное имя, а mihomo
// понимает только IP. Имя разрешаем один раз, а ответы с этого IP отдаём обратно как от имени:
// иначе клиент (и подмена FakeIP в TUN) не узнает отправителя.
type packetConn struct {
	net.PacketConn
	resolve func(domain string) (netip.Addr, error)
	access  sync.Mutex
	byName  map[M.Socksaddr]netip.AddrPort
	byAddr  map[netip.AddrPort]M.Socksaddr
}

func (c *packetConn) lookup(name M.Socksaddr) (netip.AddrPort, error) {
	c.access.Lock()
	addr, ok := c.byName[name]
	c.access.Unlock()
	if ok {
		return addr, nil
	}
	ip, err := c.resolve(name.Fqdn)
	if err != nil {
		return netip.AddrPort{}, err
	}
	addr = netip.AddrPortFrom(ip.Unmap(), name.Port)
	c.access.Lock()
	defer c.access.Unlock()
	if c.byName == nil {
		c.byName = make(map[M.Socksaddr]netip.AddrPort)
		c.byAddr = make(map[netip.AddrPort]M.Socksaddr)
	}
	c.byName[name] = addr
	c.byAddr[addr] = name
	return addr, nil
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if sa, ok := addr.(M.Socksaddr); ok {
		target := netip.AddrPortFrom(sa.Addr.Unmap(), sa.Port)
		if sa.IsFqdn() {
			var err error
			if target, err = c.lookup(sa); err != nil {
				return 0, err
			}
		}
		addr = net.UDPAddrFromAddrPort(target)
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		return n, addr, err
	}
	from := M.SocksaddrFromNet(addr).Unwrap()
	c.access.Lock()
	name, ok := c.byAddr[from.AddrPort()]
	c.access.Unlock()
	if ok {
		return n, name, nil
	}
	return n, addr, nil
}

type boundPacket struct {
	net.PacketConn
	dest M.Socksaddr
}

func (b *boundPacket) Read(p []byte) (int, error) {
	n, _, err := b.PacketConn.ReadFrom(p)
	return n, err
}
func (b *boundPacket) Write(p []byte) (int, error) { return b.PacketConn.WriteTo(p, b.dest) }
func (b *boundPacket) RemoteAddr() net.Addr        { return b.dest }

// Version of the embedded mihomo.
func Version() string { return C.Version }
