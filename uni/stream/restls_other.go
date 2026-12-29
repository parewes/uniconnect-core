//go:build !full

package stream

import (
	"context"
	"net"

	"github.com/parewes/uniconnect-core/v2/uni"
)

func (s *Stream) restls() (func(context.Context, net.Conn) (net.Conn, error), error) {
	return nil, &uni.NotHereError{What: "restls"}
}
