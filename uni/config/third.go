package config

import (
	"context"
	"encoding/base64"
	"errors"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/mux"
	"github.com/parewes/uniconnect-core/v2/uni/proto/gost"
	"github.com/parewes/uniconnect-core/v2/uni/proto/hysteria"
	"github.com/parewes/uniconnect-core/v2/uni/proto/mieru"
	"github.com/parewes/uniconnect-core/v2/uni/proto/naive"
	"github.com/parewes/uniconnect-core/v2/uni/proto/snell"
	"github.com/parewes/uniconnect-core/v2/uni/proto/ssh"
	"github.com/parewes/uniconnect-core/v2/uni/proto/ssr"
	"github.com/parewes/uniconnect-core/v2/uni/proto/sudoku"
	"github.com/parewes/uniconnect-core/v2/uni/proto/trusttunnel"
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

// third builds the servers of the less common protocols; nil if it is none of them.
func (s *Server) third(to uni.Target, st stream.Config, over tlsx.Config, via uni.Dialer, env Env) (uni.Outbound, error) {
	switch s.Protocol {
	case HysteriaV1:
		h := or(s.Hysteria1)
		c := hysteria.Config{Server: to, Auth: []byte(s.Password), TLS: over, Ports: h.Ports, HopMin: time.Duration(h.HopMin) * time.Second, HopMax: time.Duration(h.HopMax) * time.Second,
			Up: h.Up, Down: h.Down, Obfs: h.Obfs, WeChat: h.WeChat}
		if h.Auth != "" {
			var err error
			if c.Auth, err = base64.StdEncoding.DecodeString(h.Auth); err != nil {
				return nil, errors.New("hysteria: auth is not base64")
			}
		}
		return hysteria.New(c, via)
	case SSHProto:
		x := or(s.SSH)
		return ssh.New(ssh.Config{Server: to, Username: s.Username, Password: s.Password, PrivateKey: x.PrivateKey, Passphrase: x.Passphrase, HostKeys: x.HostKeys, ClientVersion: x.ClientVersion}, via)
	case SnellProto:
		x := or(s.Snell)
		return snell.New(snell.Config{Server: to, PSK: s.Password, Version: x.Version, Mode: x.Mode, Reuse: x.Reuse, Stream: st}, via)
	case ShadowsocksR:
		x := or(s.SSR)
		return ssr.New(ssr.Config{Server: to, Method: s.Method, Password: s.Password, Protocol: x.Protocol, ProtocolParam: x.ProtocolParam, Obfs: x.Obfs, ObfsParam: x.ObfsParam}, via)
	case MieruProto:
		x := or(s.Mieru)
		return mieru.New(mieru.Config{Server: to, Ports: x.Ports, UDP: x.UDP, Username: s.Username, Password: s.Password, Multiplexing: x.Multiplexing, Handshake: x.Handshake, Pattern: x.Pattern}, via)
	case SudokuProto:
		x := or(s.Sudoku)
		low, high := 10, 30
		if x.PaddingMin != nil {
			low = *x.PaddingMin
			high = max(high, low)
		}
		if x.PaddingMax != nil {
			if high = *x.PaddingMax; x.PaddingMin == nil {
				low = min(low, high)
			}
		}
		return sudoku.New(sudoku.Config{Server: to, Key: s.Password, Method: s.Method, TableType: x.TableType, Tables: x.Tables, PaddingMin: low, PaddingMax: high,
			Packed: x.Packed, Mask: !x.NoMask, PathRoot: x.PathRoot}, via)
	case NaiveProto:
		x := or(s.Naive)
		return naive.New(naive.Config{Server: to, Username: s.Username, Password: s.Password, TLS: over, QUIC: x.QUIC, Headers: x.Headers, UoT: s.UDPOverTCP}, via)
	case Trust:
		x := or(s.TrustTunnel)
		return trusttunnel.New(trusttunnel.Config{Server: to, Username: s.Username, Password: s.Password, TLS: over, QUIC: x.QUIC, BBRProfile: x.BBRProfile, Resolve: env.Resolve}, via)
	case GostRelay:
		return gost.New(gost.Config{Server: to, Username: s.Username, Password: s.Password, Stream: st}, via)
	case Pipe:
		if s.Transport == nil {
			return nil, errors.New("pipe: no transport")
		}
		return stream.Pipe(st, via, to)
	}
	return nil, nil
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
