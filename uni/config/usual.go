package config

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/mux"
	"github.com/parewes/uniconnect-core/v2/uni/proto/anytls"
	"github.com/parewes/uniconnect-core/v2/uni/proto/naive"
	"github.com/parewes/uniconnect-core/v2/uni/proto/proxy"
	"github.com/parewes/uniconnect-core/v2/uni/proto/ss"
	"github.com/parewes/uniconnect-core/v2/uni/proto/ssh"
	"github.com/parewes/uniconnect-core/v2/uni/proto/trojan"
	"github.com/parewes/uniconnect-core/v2/uni/proto/trusttunnel"
	"github.com/parewes/uniconnect-core/v2/uni/proto/tuic"
	"github.com/parewes/uniconnect-core/v2/uni/proto/vmess"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
)

func or[T any](p *T) T {
	if p == nil {
		var none T
		return none
	}
	return *p
}

func multiplexed(m *Multiplex, o uni.Outbound) (uni.Outbound, error) {
	return stream.NewMultiplex(stream.Multiplex{Protocol: m.Protocol, MaxConnections: m.MaxConnections, MinStreams: m.MinStreams, MaxStreams: m.MaxStreams,
		Padding: m.Padding, OnlyTCP: m.OnlyTCP}, o)
}

// parts is what a protocol is built of.
type parts struct {
	to   uni.Target
	st   stream.Config
	over tlsx.Config // for protocols with a TLS of their own
	via  uni.Dialer
	env  Env
}

// more are the protocols that only UniConnect Core Full has. The names are in every build, so that the others can say where
// to find them; the functions are put here by the files with the tag "full".
var more = map[string]func(*Server, parts) (uni.Outbound, error){
	HysteriaV1: nil, SnellProto: nil, ShadowsocksR: nil, MieruProto: nil, SudokuProto: nil, GostRelay: nil,
	OpenVPNProto: nil, OpenConnectProto: nil, IKEv2Proto: nil, L2TPProto: nil, DNSTTProto: nil,
}

// other builds the servers of all protocols but VLESS, Hysteria 2 and WireGuard.
func (s *Server) other(to uni.Target, st stream.Config, over tlsx.Config, via uni.Dialer, env Env) (uni.Outbound, error) {
	switch s.Protocol {
	case VMess:
		return vmess.New(vmess.Config{Server: to, ID: s.UUID, Security: s.Security, PlainUDP: s.PlainUDP, Stream: st}, via)
	case Trojan:
		return trojan.New(trojan.Config{Server: to, Password: s.Password, Stream: st}, via)
	case Shadowsocks:
		o, err := ss.New(ss.Config{Server: to, Method: s.Method, Password: s.Password, Stream: st}, via)
		if err == nil && s.UDPOverTCP {
			o = overTCP{o}
		}
		return o, err
	case SOCKS:
		return proxy.NewSOCKS5(proxy.Config{Server: to, Username: s.Username, Password: s.Password, TLS: st.TLS}, via)
	case HTTP:
		return proxy.NewHTTP(proxy.Config{Server: to, Username: s.Username, Password: s.Password, TLS: st.TLS}, via)
	case Tuic:
		c := tuic.Config{Server: to, ID: s.UUID, Password: s.Password, TLS: over}
		if t := s.TUIC; t != nil {
			c.Congestion, c.UDPStreams, c.EarlyData, c.Heartbeat = t.Congestion, t.UDPStreams, t.EarlyData, time.Duration(t.Heartbeat)*time.Millisecond
		}
		return tuic.New(c, via)
	case AnyTLSProto:
		c := anytls.Config{Server: to, Password: s.Password, Stream: st}
		if a := s.AnyTLS; a != nil {
			c.IdleTimeout, c.MinIdle = time.Duration(a.IdleTimeout)*time.Second, a.MinIdle
		}
		return anytls.New(c, via)
	case SSHProto:
		x := or(s.SSH)
		return ssh.New(ssh.Config{Server: to, Username: s.Username, Password: s.Password, PrivateKey: x.PrivateKey, Passphrase: x.Passphrase, HostKeys: x.HostKeys, ClientVersion: x.ClientVersion}, via)
	case NaiveProto:
		x := or(s.Naive)
		return naive.New(naive.Config{Server: to, Username: s.Username, Password: s.Password, TLS: over, QUIC: x.QUIC, Headers: x.Headers, UoT: s.UDPOverTCP}, via)
	case Trust:
		x := or(s.TrustTunnel)
		return trusttunnel.New(trusttunnel.Config{Server: to, Username: s.Username, Password: s.Password, TLS: over, QUIC: x.QUIC, BBRProfile: x.BBRProfile, Resolve: env.Resolve}, via)
	case Pipe:
		if s.Transport == nil {
			return nil, errors.New("pipe: no transport")
		}
		return stream.Pipe(st, via, to)
	}
	build, known := more[s.Protocol]
	if !known {
		return nil, fmt.Errorf("unknown protocol %q", s.Protocol)
	}
	if build == nil {
		where := ""
		if s.Protocol == DNSTTProto {
			where = "UniConnect Core Lite Adaptive and Full"
		}
		return nil, &uni.NotHereError{What: "the protocol " + s.Protocol, Where: where}
	}
	return build(s, parts{to, st, over, via, env})
}

// overTCP sends packets over a connection of the server, for networks that let no UDP through.
type overTCP struct{ uni.Outbound }

func (o overTCP) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	c, err := o.DialTCP(ctx, mux.UoTTarget)
	if err != nil {
		return nil, err
	}
	pc, err := mux.NewUoT(c, first)
	if err != nil {
		_ = c.Close()
	}
	return pc, err
}
