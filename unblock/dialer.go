package unblock

import (
	"context"
	"net"

	"github.com/parewes/uniconnect-core/v2/uni"
)

type dialer struct {
	uni.Dialer
	plan *Plan
}

// Over reshapes the beginning of every TCP connection that is opened through via. UDP (Hysteria 2, TUIC, WireGuard) goes as it is.
func Over(via uni.Dialer, p *Plan) uni.Dialer { return dialer{via, p} }

func (d dialer) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	c, err := d.Dialer.DialTCP(ctx, to)
	if err != nil {
		return nil, err
	}
	return Wrap(c, d.plan), nil
}
