package record

import "github.com/parewes/uniconnect-core/v2/uni/wire"

func buffer(n int) []byte { return wire.Buffer(n) }
func release(b []byte)    { wire.Release(b) }
