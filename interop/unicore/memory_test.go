package unicore

import (
	"runtime"
	"testing"
	"time"
)

func TestAutoMemoryLimit(t *testing.T) {
	l := AutoMemoryLimit()
	if l < minAutoLimit || l > maxAutoLimit {
		t.Fatalf("auto limit %d out of range", l)
	}
}

func TestShouldReclaim(t *testing.T) {
	const mib = 1 << 20
	cases := []struct {
		name             string
		delta, live, hel uint64
		since            time.Duration
		want             bool
	}{
		{"idle after a burst", 100 << 10, 8 * mib, 30 * mib, time.Hour, true},
		{"still downloading", 40 * mib, 8 * mib, 30 * mib, time.Hour, false},
		{"nothing to give back", 0, 8 * mib, 9 * mib, time.Hour, false},
		{"just reclaimed", 0, 8 * mib, 30 * mib, time.Second, false},
	}
	for _, c := range cases {
		if got := shouldReclaim(c.delta, c.live, c.hel, c.since); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// ReleaseMemory must free garbage and hand the pages back to the system.
func TestReleaseMemory(t *testing.T) {
	ReleaseMemory()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var sink [][]byte
	for i := 0; i < 64; i++ {
		sink = append(sink, make([]byte, 256<<10))
	}
	sink = nil
	_ = sink
	ReleaseMemory()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if after.HeapInuse > base.HeapInuse+4<<20 {
		t.Fatalf("heap in use %d MiB after release, %d MiB before the garbage", after.HeapInuse>>20, base.HeapInuse>>20)
	}
	if after.HeapReleased == 0 {
		t.Fatal("nothing was returned to the system")
	}
}
