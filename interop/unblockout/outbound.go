// Package unblockout is the layer "unblock" as an outbound of sing-box.
package unblockout

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/parewes/uniconnect-core/v2/unblock"
)

// Type of the sing-box outbound. A server outbound uses it as "detour": its TCP connection to the
// server is dialed directly (like "direct") and the first packets are reshaped by the plan.
const Type = "unblock"

type OutboundOptions struct {
	option.DialerOptions
	unblock.Options
}

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[OutboundOptions](registry, Type, NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	logger log.ContextLogger
	dialer N.Dialer
	plan   *unblock.Plan
}

func NewOutbound(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options OutboundOptions) (adapter.Outbound, error) {
	plan, err := unblock.Build(options.Options)
	if err != nil {
		return nil, err
	}
	d, err := dialer.NewWithOptions(dialer.Options{Context: ctx, Options: options.DialerOptions, RemoteIsDomain: true, DirectOutbound: true})
	if err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		logger:  logger,
		dialer:  d,
		plan:    plan,
	}, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	c, err := h.dialer.DialContext(ctx, network, destination)
	if err != nil || N.NetworkName(network) != N.NetworkTCP {
		return c, err
	}
	return unblock.Wrap(c, h.plan), nil
}

// UDP (Hysteria2, TUIC, QUIC) is passed through as is: this layer only reshapes TCP.
func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return h.dialer.ListenPacket(ctx, destination)
}
