package stream

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/mux"
)

var errMuxUDP = errors.New("multiplexing: UDP/443 is refused, so that programs use TCP")

// MultiplexCool is the multiplexing of Xray for VLESS ("multiplex"): mux.cool. TCP and UDP may have connections of their own.
type MultiplexCool struct {
	Concurrency    int    // streams in one connection; 0: none for TCP
	UDPConcurrency int    // 0: UDP goes together with TCP
	UDP443         string // reject by default, allow, skip: past the multiplexer
}

// Pools makes what the options say. direct has to do the rest itself.
func (m MultiplexCool) Pools(open func(context.Context) (net.Conn, error)) (*CoolPools, error) {
	if m.Concurrency < 0 || m.UDPConcurrency < 0 {
		return nil, errors.New("multiplexing: a negative number of streams")
	}
	switch m.UDP443 {
	case "", "reject", "allow", "skip":
	default:
		return nil, fmt.Errorf("multiplexing: unknown rule %q for UDP/443", m.UDP443)
	}
	p := &CoolPools{udp443: m.UDP443}
	if m.Concurrency > 0 {
		p.tcp = mux.NewPool(open, m.Concurrency)
	}
	if m.UDPConcurrency > 0 {
		p.udp = mux.NewPool(open, m.UDPConcurrency)
	}
	return p, nil
}

type CoolPools struct {
	tcp, udp *mux.Pool
	udp443   string
}

// TCP is nil if connections go one by one.
func (p *CoolPools) TCP() *mux.Pool { return p.tcp }

// UDP is nil if the packets for this target go past the pools.
func (p *CoolPools) UDP(to uni.Target) (*mux.Pool, error) {
	pool := p.udp
	if pool == nil {
		pool = p.tcp
	}
	if pool != nil && to.Port == 443 {
		switch p.udp443 {
		case "", "reject":
			return nil, errMuxUDP
		case "skip":
			return nil, nil
		}
	}
	return pool, nil
}

func (p *CoolPools) Reset() {
	for _, x := range []*mux.Pool{p.tcp, p.udp} {
		if x != nil {
			x.Reset()
		}
	}
}

func (p *CoolPools) Close() {
	for _, x := range []*mux.Pool{p.tcp, p.udp} {
		if x != nil {
			x.Close()
		}
	}
}
