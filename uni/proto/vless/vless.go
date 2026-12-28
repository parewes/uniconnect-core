// Package vless is the VLESS client: over any transport, with TLS or REALITY, with the Vision flow and UDP.
package vless

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/mux"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

const (
	commandTCP = 1
	commandUDP = 2
	commandMux = 3

	flowVision = "xtls-rprx-vision"
)

// Config describes a VLESS server.
type Config struct {
	Server     uni.Target
	ID         string
	Flow       string // "" or "xtls-rprx-vision" (also with "-udp443")
	Encryption string // "", "none" or "mlkem768x25519plus.…"
	PlainUDP   bool   // one peer per connection instead of XUDP: for old servers
	Stream     stream.Config
	Multiplex  stream.MultiplexCool
}

type client struct {
	id     [16]byte
	flow   string
	plain  bool
	stream *stream.Stream
	crypt  *encryption // nil: there is none
	pools  *stream.CoolPools
}

// New checks the config; via is how the server is reached.
func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	id, err := wire.UUID(c.ID)
	if err != nil {
		return nil, fmt.Errorf("vless: %w", err)
	}
	var crypt *encryption
	if c.Encryption != "" && c.Encryption != "none" {
		if crypt, err = newEncryption(c.Encryption); err != nil {
			return nil, fmt.Errorf("vless: %w", err)
		}
	}
	s, err := stream.New(c.Stream, via, c.Server)
	if err != nil {
		return nil, fmt.Errorf("vless: %w", err)
	}
	v := &client{id: id, plain: c.PlainUDP, stream: s, crypt: crypt}
	switch strings.TrimSuffix(c.Flow, "-udp443") {
	case "":
	case flowVision:
		if !s.Plain() && crypt == nil {
			return nil, errors.New("vless: the Vision flow needs TLS or REALITY without another transport, or the encryption")
		}
		v.flow = flowVision
	default:
		return nil, fmt.Errorf("vless: unknown flow %q", c.Flow)
	}
	if v.pools, err = c.Multiplex.Pools(func(ctx context.Context) (net.Conn, error) { return v.open(ctx, commandMux, uni.Target{}) }); err != nil {
		return nil, fmt.Errorf("vless: %w", err)
	}
	return v, nil
}

func (v *client) request(command byte, to uni.Target) ([]byte, error) {
	b := make([]byte, 0, 64+len(to.Host))
	b = append(append(b, 0), v.id[:]...)
	if v.flow == "" {
		b = append(b, 0)
	} else { // protobuf: field 1, the flow
		b = append(b, byte(2+len(v.flow)), 0x0a, byte(len(v.flow)))
		b = append(b, v.flow...)
	}
	b = append(b, command)
	if command == commandMux {
		return b, nil
	}
	return wire.AppendPortHost(b, wire.V2Ray, to)
}

func skipResponse(r io.Reader) error {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return err
	}
	if h[0] != 0 {
		return fmt.Errorf("vless: unknown version %d in the answer", h[0])
	}
	_, err := io.CopyN(io.Discard, r, int64(h[1]))
	return err
}

func (v *client) open(ctx context.Context, command byte, to uni.Target) (net.Conn, error) {
	head, err := v.request(command, to)
	if err != nil {
		return nil, err
	}
	c, err := v.stream.Dial(ctx)
	if err != nil {
		return nil, err
	}
	if v.crypt != nil {
		s, err := v.crypt.client(ctx, c)
		if err != nil {
			return nil, fmt.Errorf("vless: %w", err)
		}
		var out net.Conn = wire.NewHeadConn(s, head, skipResponse)
		if v.flow == flowVision { // only the encryption is dropped then, not what is outside of it
			out = newVision(out, s.under(), s.rest, v.id)
		}
		return out, nil
	}
	var out net.Conn = wire.NewHeadConn(c, head, skipResponse)
	if v.flow == flowVision {
		raw, rest, err := tlsx.Unwrap(c)
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		out = newVision(out, raw, rest, v.id)
	}
	return out, nil
}

func (v *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	if p := v.pools.TCP(); p != nil && v.flow == "" { // servers of Xray break a multiplexer with TCP inside of Vision
		return p.DialTCP(ctx, to)
	}
	return v.open(ctx, commandTCP, to)
}

func (v *client) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	if p, err := v.pools.UDP(first); p != nil || err != nil {
		if err != nil {
			return nil, fmt.Errorf("vless: %w", err)
		}
		return p.ListenUDP(ctx, first)
	}
	if v.plain && v.flow == "" {
		c, err := v.open(ctx, commandUDP, first)
		if err != nil {
			return nil, err
		}
		return mux.NewPackets(c, first), nil
	}
	c, err := v.open(ctx, commandMux, first)
	if err != nil {
		return nil, err
	}
	return mux.NewXUDP(c, first), nil
}

func (v *client) Close() error {
	v.pools.Close()
	v.stream.Close()
	return nil
}
