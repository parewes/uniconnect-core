package group

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// slow is a server that answers after a while, or not at all.
type slow struct {
	uni.Direct
	name  string
	delay time.Duration
	dead  atomic.Bool
}

func (s *slow) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	if s.dead.Load() {
		return nil, net.ErrClosed
	}
	time.Sleep(s.delay)
	return s.Direct.DialTCP(ctx, to)
}

func (s *slow) Close() error { return nil }

func names(g *Group, n int) map[string]int {
	out := map[string]int{}
	for range n {
		g.mu.Lock()
		m := g.choose()
		g.mu.Unlock()
		if m == nil {
			out["none"]++
		} else {
			out[m.(*slow).name]++
		}
	}
	return out
}

func members(list ...*slow) (out []Member) {
	for _, s := range list {
		out = append(out, Member{s.name, s})
	}
	return
}

func TestWithoutMeasuring(t *testing.T) {
	a, b, c := &slow{name: "a"}, &slow{name: "b"}, &slow{name: "c"}
	if got := names(New(Config{Strategy: RoundRobin, Members: members(c, a, b)}), 30); got["a"] != 10 || got["b"] != 10 || got["c"] != 10 {
		t.Errorf("round robin: %v", got)
	}
	if got := names(New(Config{Strategy: Random, Members: members(a, b, c)}), 300); got["a"] < 50 || got["b"] < 50 || got["c"] < 50 {
		t.Errorf("random: %v", got)
	}
	g := New(Config{Strategy: LeastPing, Members: members(a, b), Fallback: b, First: a})
	if g.pick() != uni.Outbound(b) {
		t.Error("nobody has been measured, and it is not the fallback")
	}
	if g := New(Config{Strategy: LeastPing, Members: members(a, b), First: a}); g.pick() != uni.Outbound(a) {
		t.Error("no fallback, and it is not the first server")
	}
}

func TestLeastLoad(t *testing.T) {
	a, b, c, d := &slow{name: "a"}, &slow{name: "b"}, &slow{name: "c"}, &slow{name: "d"}
	ms := time.Millisecond
	results := map[string]*result{}
	for name, delays := range map[string][]time.Duration{"a": {100 * ms, 102 * ms, 98 * ms}, "b": {50 * ms, 90 * ms, 10 * ms}, "c": {30 * ms, 330 * ms, 30 * ms}, "d": {failed, failed, 20 * ms}} {
		r := &result{}
		for _, x := range delays {
			r.samples = append(r.samples, sample{time.Now(), x})
		}
		results[name] = r
	}
	for _, x := range []struct {
		name string
		load Load
		want []string
	}{
		{"the steadiest", Load{}, []string{"a"}},
		{"two", Load{Expected: 2, Tolerance: 0.5}, []string{"a", "b"}},
		{"more than there are", Load{Expected: 9}, []string{"a", "b", "c", "d"}},
		{"not too slow", Load{Expected: 2, MaxRTT: 90 * ms, Tolerance: 0.5}, []string{"b"}},
		{"a line", Load{Baselines: []time.Duration{60 * ms}, Tolerance: 0.5}, []string{"a", "b"}},
		{"nobody is under the line", Load{Baselines: []time.Duration{ms}, Tolerance: 0.5}, []string{"none"}},
		{"nobody, but one is expected", Load{Expected: 1, Baselines: []time.Duration{ms}, Tolerance: 0.5}, []string{"a"}},
	} {
		g := New(Config{Strategy: LeastLoad, Members: members(a, b, c, d), Load: x.load, Probe: &Probe{Samples: 3, Interval: time.Minute}})
		g.results = results
		var got []string
		for name := range names(g, 400) {
			got = append(got, name)
		}
		if slices.Sort(got); !slices.Equal(got, x.want) {
			t.Errorf("%s: %v, expected %v", x.name, got, x.want)
		}
	}
	g := New(Config{Strategy: LeastLoad, Members: members(a), Probe: &Probe{Samples: 3, Interval: time.Minute}})
	g.results = map[string]*result{"a": {samples: []sample{{time.Now().Add(-7 * time.Minute), 10 * ms}}}}
	if got := names(g, 1); got["none"] != 1 {
		t.Errorf("an old result still counts: %v", got)
	}
}

func TestMeasuring(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer site.Close()
	fast, far, dead := &slow{name: "fast"}, &slow{name: "far", delay: 150 * time.Millisecond}, &slow{name: "dead"}
	dead.dead.Store(true)
	is := func(g *Group, name string) {
		t.Helper()
		for end := time.Now().Add(8 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			g.pick()
			got := names(g, 20)
			if got[name] == 20 {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%v, expected %s", got, name)
			}
		}
	}
	for _, together := range []bool{true, false} {
		g := New(Config{Strategy: LeastPing, Members: members(far, dead, fast), Fallback: dead, Probe: &Probe{URL: site.URL, Interval: 50 * time.Millisecond, Together: together}})
		is(g, "fast")
		fast.dead.Store(true)
		is(g, "far")
		fast.dead.Store(false)
		is(g, "fast")

		// nobody uses it: the measuring stops, and begins again with the next use
		g.mu.Lock()
		g.used = time.Now().Add(-2 * sleepy)
		g.mu.Unlock()
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			g.mu.Lock()
			asleep := g.asleep
			g.mu.Unlock()
			if asleep {
				break
			}
			if time.Now().After(end) {
				t.Fatal("it goes on measuring for nobody")
			}
		}
		fast.dead.Store(true)
		is(g, "far")
		fast.dead.Store(false)
		_ = g.Close()
	}
}
