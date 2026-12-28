// Package group makes one server of several: it measures them and picks one for every connection. The strategies and the
// way of measuring are those of the balancers of Xray (app/router and app/observatory, MPL-2.0), because subscriptions
// describe them in its words.
package group

import (
	"cmp"
	"context"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/browser"
)

// Strategies.
const (
	Random     = "random"
	RoundRobin = "round-robin"
	LeastPing  = "least-ping" // the fastest at the last look
	LeastLoad  = "least-load" // the steadiest of many looks
)

type Member struct {
	Tag string
	uni.Outbound
}

type Config struct {
	Strategy string
	Members  []Member
	// Fallback is taken if no member fits; nil: the first of all servers, as Xray does.
	Fallback, First uni.Outbound
	Probe           *Probe // nil: nobody is measured
	Load            Load
}

// Probe is how the members are measured.
type Probe struct {
	URL      string
	Interval time.Duration
	Together bool // all at once; otherwise one after another with the interval between them
	// Samples: every member is measured so many times, at random moments, in as many intervals, and the results are kept for
	// twice as long. Zero: only the last result counts.
	Samples int
	Method  string
	Timeout time.Duration
	// Connectivity is opened directly when a member fails: if it does not open either, the member is not to blame.
	Connectivity string
	Direct       uni.Dialer
}

// Load is for LeastLoad.
type Load struct {
	Expected  int             // so many of the best take turns
	MaxRTT    time.Duration   // slower ones do not take part
	Tolerance float64         // nor do those with a bigger part of failures; 0: any
	Baselines []time.Duration // steps of the deviation
}

const (
	defaultURL   = "https://www.google.com/generate_204"
	defaultBurst = "https://connectivitycheck.gstatic.com/generate_204"
	failed       = time.Duration(math.MaxInt64)
	// sleepy: nobody has used the group for so long that measuring it is a waste.
	sleepy = 30 * time.Minute
)

type Group struct {
	c Config

	mu      sync.Mutex
	results map[string]*result
	turn    int
	used    time.Time
	asleep  bool
	stop    context.CancelFunc // of the measuring; nil: it has not begun
	closed  bool
}

type sample struct {
	at    time.Time
	delay time.Duration // failed: there was no answer
}

type result struct {
	alive   bool
	delay   time.Duration
	samples []sample
}

func New(c Config) *Group {
	c.Members = slices.Clone(c.Members)
	slices.SortStableFunc(c.Members, func(a, b Member) int { return strings.Compare(a.Tag, b.Tag) })
	if p := c.Probe; p != nil {
		x := *p
		if x.Method == "" {
			x.Method = http.MethodGet
			if x.Samples > 0 {
				x.Method = http.MethodHead
			}
		}
		if x.URL == "" {
			x.URL = defaultURL
			if x.Samples > 0 {
				x.URL = defaultBurst
			}
		}
		if x.Interval <= 0 {
			x.Interval = 10 * time.Second
			if x.Samples > 0 {
				x.Interval = time.Minute
			}
		}
		if x.Samples > 0 {
			x.Interval = max(x.Interval, 10*time.Second)
		}
		if x.Timeout <= 0 {
			x.Timeout = 5 * time.Second
		}
		if x.Direct == nil {
			x.Direct = &uni.Direct{}
		}
		c.Probe = &x
	}
	return &Group{c: c, results: map[string]*result{}}
}

// touch begins the measuring with the first use: a subscription may have many groups, and only one of them works.
func (g *Group) touch() {
	g.used = time.Now()
	if g.c.Probe == nil || g.closed || g.stop != nil && !g.asleep {
		return
	}
	if g.stop != nil {
		g.stop()
	}
	g.asleep = false
	var ctx context.Context
	ctx, g.stop = context.WithCancel(context.Background())
	if g.c.Probe.Samples > 0 {
		go g.sampling(ctx)
	} else {
		go g.watch(ctx)
	}
}

func (g *Group) pick() uni.Outbound {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.touch()
	if m := g.choose(); m != nil {
		return m
	}
	if g.c.Fallback != nil {
		return g.c.Fallback
	}
	return g.c.First
}

// choose is under mu.
func (g *Group) choose() uni.Outbound {
	switch g.c.Strategy {
	case LeastPing:
		var best uni.Outbound
		least := failed
		for _, m := range g.c.Members {
			if alive, delay := g.look(m.Tag); alive && delay < least {
				best, least = m.Outbound, delay
			}
		}
		return best
	case LeastLoad:
		return g.steady()
	}
	list := g.c.Members
	if g.c.Fallback != nil { // Xray looks at the results only then
		list = slices.DeleteFunc(slices.Clone(list), func(m Member) bool {
			if g.results[m.Tag] == nil {
				return false // not measured yet
			}
			alive, _ := g.look(m.Tag)
			return !alive
		})
	}
	if len(list) == 0 {
		return nil
	}
	if g.c.Strategy == RoundRobin {
		m := list[g.turn%len(list)]
		g.turn = (g.turn + 1) % len(list)
		return m.Outbound
	}
	return list[rand.IntN(len(list))].Outbound
}

func (g *Group) look(tag string) (alive bool, delay time.Duration) {
	r := g.results[tag]
	if r == nil {
		return false, 0
	}
	if g.c.Probe == nil || g.c.Probe.Samples == 0 {
		return r.alive, r.delay
	}
	s := g.stats(r)
	return s.all != s.failed, s.average
}

type stats struct {
	all, failed        int
	average, deviation time.Duration
}

func (g *Group) stats(r *result) (s stats) {
	validity := g.c.Probe.Interval * time.Duration(g.c.Probe.Samples) * 2
	var good []time.Duration
	var sum time.Duration
	for _, x := range r.samples {
		if time.Since(x.at) > validity {
			continue
		}
		if s.all++; x.delay == failed {
			s.failed++
			continue
		}
		good = append(good, x.delay)
		sum += x.delay
	}
	if len(good) == 0 {
		return
	}
	s.average = sum / time.Duration(len(good))
	if len(good) == 1 { // one result says nothing about the deviation: it must not look perfect
		s.deviation = s.average / 2
		return
	}
	var squares float64
	for _, d := range good {
		squares += math.Pow(float64(d-s.average), 2)
	}
	s.deviation = time.Duration(math.Sqrt(squares / float64(len(good))))
	return
}

func (g *Group) steady() uni.Outbound {
	type node struct {
		Member
		stats
	}
	var nodes []node
	o := g.c.Load
	for _, m := range g.c.Members {
		alive, delay := g.look(m.Tag)
		if !alive || o.MaxRTT > 0 && delay >= o.MaxRTT {
			continue
		}
		s := stats{all: 1, failed: 1, average: delay, deviation: delay}
		if g.c.Probe != nil && g.c.Probe.Samples > 0 {
			if s = g.stats(g.results[m.Tag]); o.Tolerance > 0 && float64(s.failed)/float64(s.all) > o.Tolerance {
				continue
			}
		}
		nodes = append(nodes, node{m, s})
	}
	if len(nodes) == 0 {
		return nil
	}
	slices.SortStableFunc(nodes, func(a, b node) int {
		return cmp.Or(cmp.Compare(a.deviation, b.deviation), cmp.Compare(a.average, b.average), cmp.Compare(a.failed, b.failed), cmp.Compare(b.all, a.all))
	})
	n := min(max(o.Expected, 1), len(nodes))
	if len(o.Baselines) > 0 && o.Expected <= len(nodes) {
		count := 0
		for _, line := range o.Baselines {
			for count < len(nodes) && nodes[count].deviation < line {
				count++
			}
			if count >= n {
				break
			}
		}
		if o.Expected > 0 {
			count = max(count, o.Expected)
		}
		if n = count; n == 0 {
			return nil
		}
	}
	return nodes[rand.IntN(n)].Outbound
}

// ---------- measuring ----------

// sleeping stops the measuring of a group that nobody uses.
func (g *Group) sleeping() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.asleep = time.Since(g.used) > sleepy
	return g.asleep
}

func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (g *Group) watch(ctx context.Context) {
	p := g.c.Probe
	one := func(m Member) {
		delay := g.measure(ctx, m, p.URL)
		g.mu.Lock()
		defer g.mu.Unlock()
		if ctx.Err() == nil {
			g.results[m.Tag] = &result{alive: delay != failed, delay: delay}
		}
	}
	for !g.sleeping() {
		if p.Together {
			var wg sync.WaitGroup
			for _, m := range g.c.Members {
				wg.Go(func() { one(m) })
			}
			wg.Wait()
			if !pause(ctx, p.Interval) {
				return
			}
			continue
		}
		for _, m := range g.c.Members {
			if one(m); !pause(ctx, p.Interval) {
				return
			}
		}
	}
}

func (g *Group) sampling(ctx context.Context) {
	p := g.c.Probe
	one := func(m Member) {
		delay := g.measure(ctx, m, p.URL)
		if delay == failed && p.Connectivity != "" && g.measure(ctx, p.Direct, p.Connectivity) == failed {
			return // it is the network
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		r := g.results[m.Tag]
		if r == nil {
			r = &result{}
			g.results[m.Tag] = r
		}
		if r.samples = append(r.samples, sample{time.Now(), delay}); len(r.samples) > p.Samples {
			r.samples = r.samples[len(r.samples)-p.Samples:]
		}
	}
	for _, m := range g.c.Members { // something to begin with
		go one(m)
	}
	round := p.Interval * time.Duration(p.Samples)
	for !g.sleeping() {
		for _, m := range g.c.Members {
			for range p.Samples {
				go func() {
					if pause(ctx, rand.N(round)) {
						one(m)
					}
				}()
			}
		}
		if !pause(ctx, round) {
			return
		}
	}
}

func (g *Group) measure(ctx context.Context, via uni.Dialer, link string) time.Duration {
	ctx, cancel := context.WithTimeout(ctx, g.c.Probe.Timeout)
	defer cancel()
	cl := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, TLSHandshakeTimeout: 5 * time.Second, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			to, err := uni.ParseTarget(addr)
			if err != nil {
				return nil, err
			}
			return via.DialTCP(ctx, to)
		}},
	}
	req, err := http.NewRequestWithContext(ctx, g.c.Probe.Method, link, nil)
	if err != nil {
		return failed
	}
	browser.Headers(req.Header, browser.Page)
	start := time.Now()
	resp, err := cl.Do(req)
	if err != nil {
		return failed
	}
	defer resp.Body.Close()
	if g.c.Probe.Samples > 0 && req.Method == http.MethodGet {
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			return failed
		}
	}
	return max(time.Since(start), 1)
}

// ---------- uni.Outbound ----------

func (g *Group) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	return g.pick().DialTCP(ctx, to)
}

func (g *Group) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	return g.pick().ListenUDP(ctx, first)
}

// Close stops the measuring. The members belong to somebody else.
func (g *Group) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed = true; g.stop != nil {
		g.stop()
	}
	return nil
}
