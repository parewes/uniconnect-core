package native

import (
	"context"
	"math"
	"runtime/debug"
	"runtime/metrics"
	"time"
)

// MemoryOptions tune the Go runtime for a program that runs for months next to others. The zero value is right for a router.
type MemoryOptions struct {
	// LimitMiB is the soft limit of the memory of the runtime. 0: automatic, -1: none.
	LimitMiB int
	// GCPercent is how much garbage may gather, in percent of what is in use. 0: 50, -1: as usual in Go (100).
	GCPercent int
	// NoReclaim: memory is not given back to the system when the traffic stops.
	NoReclaim bool
	// Keep leaves the runtime as it is.
	Keep bool
}

const (
	usualGC   = 50
	mostLimit = 128 << 20
	lastLimit = 20 << 20 // with less the program would only collect garbage

	bigMachine = 2 << 30 // a computer, not a router
	bigLimit   = 768 << 20

	reclaimEvery = 5 * time.Second
	reclaimGap   = 30 * time.Second
	quiet        = 1 << 20 // so little is allocated between two looks when nothing goes on
	waste        = 2 << 20 // so much must be free for the work to be worth it
)

// small: there is so little memory that the windows of the connections have to be small too.
func (o MemoryOptions) small() bool { return !o.Keep && o.limit() < mostLimit }

func (o MemoryOptions) limit() int64 {
	switch {
	case o.LimitMiB < 0:
		return math.MaxInt64
	case o.LimitMiB > 0:
		return max(int64(o.LimitMiB)<<20, lastLimit)
	}
	total := totalMemory()
	switch {
	case total >= bigMachine:
		return min(total/8, bigLimit)
	case total > 0:
		return min(max(total/6, lastLimit), mostLimit)
	}
	return mostLimit
}

// capacity is how many TCP connections and UDP sessions fit into the memory. An open connection through VLESS with REALITY
// takes about fifty kilobytes, most of it for TLS and for the stacks of two goroutines.
func (o MemoryOptions) capacity() (conns, flows int) {
	const program, one = 8 << 20, 64 << 10
	conns = int(min(max(o.limit()-program, program)/one, 12000))
	return conns, max(conns/3, 64)
}

func (o MemoryOptions) apply() {
	if o.Keep {
		return
	}
	percent := o.GCPercent
	switch {
	case percent == 0:
		percent = usualGC
	case percent < 0:
		percent = 100
	}
	debug.SetGCPercent(percent)
	debug.SetMemoryLimit(o.limit())
}

// reclaim gives memory back to the system when the traffic has stopped. Go does that too, but only minutes later: its
// garbage collector runs when a program allocates, and an idle one does not.
func reclaim(ctx context.Context) {
	samples := []metrics.Sample{{Name: "/gc/heap/allocs:bytes"}, {Name: "/gc/heap/live:bytes"},
		{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/memory/classes/heap/free:bytes"}}
	read := func() (allocated, live, held uint64) {
		metrics.Read(samples)
		for _, s := range samples {
			if s.Value.Kind() != metrics.KindUint64 {
				return
			}
		}
		return samples[0].Value.Uint64(), samples[1].Value.Uint64(), samples[2].Value.Uint64() + samples[3].Value.Uint64()
	}
	before, _, _ := read()
	var last time.Time
	for pause(ctx, reclaimEvery) {
		allocated, live, held := read()
		if allocated-before < quiet && held > live+waste && time.Since(last) > reclaimGap {
			debug.FreeOSMemory()
			last = time.Now()
			allocated, _, _ = read()
		}
		before = allocated
	}
}
