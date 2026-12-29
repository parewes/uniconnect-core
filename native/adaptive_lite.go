//go:build lite

package native

import (
	"context"
	"net"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// The profile "lite" has no adaptive module: a config that wants it is refused, see parse.

const hasAdaptive = false

type selection struct{}

func newSelection(*format, route.Catalog, route.Sets) (*selection, error) { return nil, nil }

type guard struct{}

func newGuard(*Core) *guard                                                            { return &guard{} }
func (*guard) use(*state)                                                              {}
func (*guard) close()                                                                  {}
func (*guard) networkChanged()                                                         {}
func (*guard) watch(ctx context.Context, _ *state, _ *asked) context.Context           { return ctx }
func watchedConnOf(_ context.Context, c net.Conn, err error) (net.Conn, error)         { return c, err }
func watchedPacketsOf(_ context.Context, pc uni.PacketConn, _ net.Addr) uni.PacketConn { return pc }

// Adaptive says that there is no such module here.
func (c *Core) Adaptive() any {
	return map[string]any{"on": false, "problem": c.Adapt(context.Background(), "").Error(), "services": []any{}}
}

// Adapt has nothing to look for a way with.
func (*Core) Adapt(context.Context, string) error {
	return &uni.NotHereError{What: "the adaptive module", Where: "UniConnect Core Lite Adaptive and Full"}
}

// ChangeAdaptive has nothing to change.
func (c *Core) ChangeAdaptive(string, *string, *bool) error { return c.Adapt(context.Background(), "") }

// DropAdaptive has nothing to delete.
func (c *Core) DropAdaptive(string) error { return c.Adapt(context.Background(), "") }

// Adapting says whether the first search is still going on.
func (*Core) Adapting() bool { return false }
