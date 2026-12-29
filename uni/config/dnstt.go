//go:build !lite

package config

import (
	"errors"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/proto/dnstt"
)

func init() {
	more[DNSTTProto] = func(s *Server, p parts) (uni.Outbound, error) {
		if s.DNSTT == nil {
			return nil, errors.New("dnstt: no domain, key and resolver")
		}
		x := *s.DNSTT
		return dnstt.New(dnstt.Config{Domain: x.Domain, PublicKey: x.PublicKey, Resolver: x.Resolver, ServerName: x.ServerName, Insecure: x.Insecure, Senders: x.Senders, Resolve: p.env.Resolve}, p.via)
	}
}
