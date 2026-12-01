package unicore

import (
	"os"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"time"
)

// MemoryOptions tune the Go runtime for a long-running core.
//
// Defaults (zero value): GC percent 50, a soft memory limit that depends on the RAM of the device,
// and the idle reclaimer. GOGC / GOMEMLIMIT from the environment and experimental.debug from the
// config always win over these defaults.
type MemoryOptions struct {
	// LimitMiB is the soft memory limit in MiB. 0 = automatic, -1 = no limit.
	LimitMiB int
	// GCPercent is the GC target. 0 = automatic (50), -1 = Go default (100).
	GCPercent int
	// NoReclaim disables returning memory to the system after traffic stops.
	NoReclaim bool
	// Keep leaves the runtime settings untouched (used by Check).
	Keep bool
}

const (
	defaultGCPercent = 50
	maxAutoLimit     = 256 << 20
	minAutoLimit     = 32 << 20
)

var applyOnce sync.Mutex

func (m MemoryOptions) apply() {
	if m.Keep {
		return
	}
	applyOnce.Lock()
	defer applyOnce.Unlock()
	if _, set := os.LookupEnv("GOGC"); !set {
		switch {
		case m.GCPercent > 0:
			debug.SetGCPercent(m.GCPercent)
		case m.GCPercent == 0:
			debug.SetGCPercent(defaultGCPercent)
		}
	}
	if _, set := os.LookupEnv("GOMEMLIMIT"); !set {
		switch {
		case m.LimitMiB > 0:
			debug.SetMemoryLimit(int64(m.LimitMiB) << 20)
		case m.LimitMiB == 0:
			debug.SetMemoryLimit(AutoMemoryLimit())
		}
	}
}

// AutoMemoryLimit is the soft limit used by default: a quarter of the RAM, between 32 and 256 MiB.
// The core normally needs 10–40 MiB, so on a PC the limit only matters if something goes wrong;
// on a router with 128 MiB of RAM it keeps the core from pushing everything else out.
func AutoMemoryLimit() int64 {
	limit := int64(maxAutoLimit)
	if total := totalMemory(); total > 0 && total/4 < limit {
		limit = total / 4
	}
	if limit < minAutoLimit {
		limit = minAutoLimit
	}
	return limit
}

// reclaimer gives memory back to the system once traffic stops.
//
// The Go GC runs only when the program allocates, so after a big download the heap stays at its peak
// until the forced GC two minutes later, and then the scavenger returns pages slowly. For a core that
// sits in the tray all day that is the number users see in the task manager. Every few seconds we look
// at how much was allocated since the last look; if almost nothing (idle) and a noticeable amount of
// memory is held but not used by live objects, we run a GC and return the free pages at once.
type reclaimer struct {
	done chan struct{}
	wg   sync.WaitGroup
}

const (
	reclaimEvery     = 5 * time.Second
	reclaimIdleAlloc = 1 << 20          // allocated per interval below this = idle
	reclaimMinWaste  = 2 << 20          // held but not live above this = worth a GC
	reclaimMinGap    = 30 * time.Second // light steady traffic (music, calls) must not cause a GC every tick
)

// shouldReclaim: traffic has stopped (little was allocated since the last look), a noticeable amount
// of memory is held but not used by live objects, and the last reclaim was not just now.
func shouldReclaim(allocDelta, live, held uint64, sinceLast time.Duration) bool {
	return allocDelta < reclaimIdleAlloc && held > live+reclaimMinWaste && sinceLast >= reclaimMinGap
}

// ReleaseMemory runs two GCs and returns all free pages to the system. Two, because buffer pools
// (sync.Pool in sing-box, Xray and mihomo) survive one GC in the victim cache: after a burst of traffic
// they hold several MiB of 32–128 KiB buffers that nothing will use until the next burst.
func ReleaseMemory() {
	runtime.GC()
	debug.FreeOSMemory()
}

func newReclaimer() *reclaimer { return &reclaimer{done: make(chan struct{})} }

func (r *reclaimer) start() {
	r.wg.Add(1)
	go r.loop()
}

func (r *reclaimer) stop() {
	select {
	case <-r.done:
	default:
		close(r.done)
	}
	r.wg.Wait()
}

func (r *reclaimer) loop() {
	defer r.wg.Done()
	samples := []metrics.Sample{
		{Name: "/gc/heap/allocs:bytes"},
		{Name: "/gc/heap/live:bytes"},
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
	}
	read := func() (allocs, live, held uint64) {
		metrics.Read(samples)
		for _, s := range samples {
			if s.Value.Kind() != metrics.KindUint64 {
				return 0, 0, 0
			}
		}
		return samples[0].Value.Uint64(), samples[1].Value.Uint64(),
			samples[2].Value.Uint64() + samples[3].Value.Uint64()
	}
	lastAllocs, _, _ := read()
	var lastReclaim time.Time
	ticker := time.NewTicker(reclaimEvery)
	defer ticker.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-ticker.C:
		}
		allocs, live, held := read()
		delta := allocs - lastAllocs
		lastAllocs = allocs
		if shouldReclaim(delta, live, held, time.Since(lastReclaim)) {
			ReleaseMemory()
			lastReclaim = time.Now()
			lastAllocs, _, _ = read()
		}
	}
}
