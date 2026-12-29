//go:build full

package config

import (
	"encoding/base64"
	"errors"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/proto/gost"
	"github.com/parewes/uniconnect-core/v2/uni/proto/hysteria"
	"github.com/parewes/uniconnect-core/v2/uni/proto/ipsec"
	"github.com/parewes/uniconnect-core/v2/uni/proto/mieru"
	"github.com/parewes/uniconnect-core/v2/uni/proto/openconnect"
	"github.com/parewes/uniconnect-core/v2/uni/proto/openvpn"
	"github.com/parewes/uniconnect-core/v2/uni/proto/snell"
	"github.com/parewes/uniconnect-core/v2/uni/proto/ssr"
	"github.com/parewes/uniconnect-core/v2/uni/proto/sudoku"
)

func init() {
	more[HysteriaV1] = func(s *Server, p parts) (uni.Outbound, error) {
		h := or(s.Hysteria1)
		c := hysteria.Config{Server: p.to, Auth: []byte(s.Password), TLS: p.over, Ports: h.Ports, HopMin: time.Duration(h.HopMin) * time.Second, HopMax: time.Duration(h.HopMax) * time.Second,
			Up: h.Up, Down: h.Down, Obfs: h.Obfs, WeChat: h.WeChat}
		if h.Auth != "" {
			var err error
			if c.Auth, err = base64.StdEncoding.DecodeString(h.Auth); err != nil {
				return nil, errors.New("hysteria: auth is not base64")
			}
		}
		return hysteria.New(c, p.via)
	}
	more[SnellProto] = func(s *Server, p parts) (uni.Outbound, error) {
		x := or(s.Snell)
		return snell.New(snell.Config{Server: p.to, PSK: s.Password, Version: x.Version, Mode: x.Mode, Reuse: x.Reuse, Stream: p.st}, p.via)
	}
	more[ShadowsocksR] = func(s *Server, p parts) (uni.Outbound, error) {
		x := or(s.SSR)
		return ssr.New(ssr.Config{Server: p.to, Method: s.Method, Password: s.Password, Protocol: x.Protocol, ProtocolParam: x.ProtocolParam, Obfs: x.Obfs, ObfsParam: x.ObfsParam}, p.via)
	}
	more[MieruProto] = func(s *Server, p parts) (uni.Outbound, error) {
		x := or(s.Mieru)
		return mieru.New(mieru.Config{Server: p.to, Ports: x.Ports, UDP: x.UDP, Username: s.Username, Password: s.Password, Multiplexing: x.Multiplexing, Handshake: x.Handshake, Pattern: x.Pattern}, p.via)
	}
	more[SudokuProto] = func(s *Server, p parts) (uni.Outbound, error) {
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
		return sudoku.New(sudoku.Config{Server: p.to, Key: s.Password, Method: s.Method, TableType: x.TableType, Tables: x.Tables, PaddingMin: low, PaddingMax: high,
			Packed: x.Packed, Mask: !x.NoMask, PathRoot: x.PathRoot}, p.via)
	}
	more[OpenVPNProto] = func(s *Server, p parts) (uni.Outbound, error) {
		x := or(s.OpenVPN)
		return openvpn.New(openvpn.Config{Server: p.to, TCP: x.TCP, CA: x.CA, Cert: x.Cert, Key: x.Key, TLSAuth: x.TLSAuth, TLSCrypt: x.TLSCrypt, TLSCryptV2: x.TLSCryptV2,
			Direction: x.KeyDirection, Username: s.Username, Password: s.Password, Ciphers: x.Ciphers, Cipher: x.Cipher, Auth: x.Auth, Name: x.Name, Insecure: x.Insecure,
			Framing: x.Framing, MTU: x.MTU, Resolve: p.env.Resolve}, p.via)
	}
	more[OpenConnectProto] = func(s *Server, p parts) (uni.Outbound, error) {
		x := or(s.OpenConnect)
		if p.over.ServerName == "" {
			p.over.ServerName = s.Address
		}
		return openconnect.New(openconnect.Config{Server: p.to, TLS: p.over, Username: s.Username, Password: s.Password, Group: x.Group, Path: x.Path, MTU: x.MTU, Resolve: p.env.Resolve}, p.via)
	}
	more[IKEv2Proto] = func(s *Server, p parts) (uni.Outbound, error) {
		x := or(s.IPsec)
		return ipsec.New(ipsec.Config{Server: p.to, PSK: x.PSK, Username: s.Username, Password: s.Password, Cert: x.Cert, Key: x.Key, CA: x.CA, Insecure: x.Insecure,
			LocalID: x.LocalID, RemoteID: x.RemoteID, MTU: x.MTU, Resolve: p.env.Resolve}, p.via)
	}
	more[L2TPProto] = func(s *Server, p parts) (uni.Outbound, error) {
		x := or(s.IPsec)
		return ipsec.NewL2TP(ipsec.L2TPConfig{Server: p.to, PSK: x.PSK, Username: s.Username, Password: s.Password, MTU: x.MTU, Resolve: p.env.Resolve}, p.via)
	}
	more[GostRelay] = func(s *Server, p parts) (uni.Outbound, error) {
		return gost.New(gost.Config{Server: p.to, Username: s.Username, Password: s.Password, Stream: p.st}, p.via)
	}
}
