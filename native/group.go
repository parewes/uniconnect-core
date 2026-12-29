package native

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// The kinds of groups.
const (
	kindSelect  = "select"      // the server that the owner has chosen
	kindFastest = "urltest"     // the one with the shortest delay
	kindBalance = "balance"     // all at once: a site stays with its server
	kindTurns   = "round-robin" // all at once, one after another
)

const (
	defaultProbe    = "https://www.gstatic.com/generate_204"
	defaultInterval = 3 * time.Minute
	minInterval     = 10 * time.Second
	probeTimeout    = 8 * time.Second
	probesAtOnce    = 3 // every one is a handshake: a router has a small processor
	tolerance       = 50 * time.Millisecond
	unused          = 30 * time.Minute // a group that nobody has used for so long is not measured
	hurry           = 15 * time.Second // a server that has just failed is looked at again after that
	attemptTimeout  = 10 * time.Second // for one server, if there is another to try
)

// node is a server, a group or "direct": something that connections go through. It outlives a change of the config if
// nothing of it has changed.
type node struct {
	id    string
	mark  string // how it is written, together with everything it depends on
	kind  string // the protocol; empty for a group
	out   uni.Outbound
	group *group

	at      uni.Target // the server itself
	packets bool       // it is reached by UDP: there is no connection to time

	// onePeer: a packet socket of this server reaches only the address it was opened for (VLESS without XUDP).
	onePeer bool

	// build makes the outbound anew. The network has changed, and the outbound keeps connections that it cannot drop.
	build func() (uni.Outbound, error)
	mu    sync.RWMutex // guards out against build
}

func (n *node) outbound() uni.Outbound {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.out
}

// dialTCP returns the server that the connection goes through too.
func (n *node) dialTCP(ctx context.Context, to uni.Target) (net.Conn, *node, error) {
	if n.group != nil {
		return try(ctx, n.group, to, (*node).dialTCP)
	}
	c, err := n.outbound().DialTCP(ctx, to)
	return c, n, err
}

func (n *node) listenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, *node, error) {
	if n.group != nil {
		return try(ctx, n.group, first, (*node).listenUDP)
	}
	c, err := n.outbound().ListenUDP(ctx, first)
	return c, n, err
}

// one: a packet socket of this server is for one peer. Only then it can be opened for a name: the answers of the others would
// have to be told apart.
func (n *node) one() bool { return n.group == nil && n.onePeer }

// DialTCP and ListenUDP: others may go through a node, a server with "via" or a question to DNS.
func (n *node) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	c, _, err := n.dialTCP(ctx, to)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (n *node) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	c, _, err := n.listenUDP(ctx, first)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// carries says whether a connection through the server leaf would be right for n: an open connection is not broken for a
// better server, only for a server that n does not lead to any more.
func (n *node) carries(leaf *node) bool {
	switch {
	case n == leaf:
		return true
	case n.group == nil:
		return false
	case n.group.kind == kindSelect:
		return n.group.current().carries(leaf)
	}
	return slices.ContainsFunc(n.group.members, func(m *node) bool { return m.carries(leaf) })
}

// settled is what n leads to when only choices of the owner are on the way; a group that measures leads to several servers.
func (n *node) settled() *node {
	for n.group != nil && n.group.kind == kindSelect {
		n = n.group.current()
	}
	return n
}

// chain is the way from a server up to n.
func (n *node) chain(leaf *node) []string {
	if n == leaf || n.group == nil {
		return []string{n.id}
	}
	if n.group.kind == kindSelect {
		if m := n.group.current(); m.carries(leaf) {
			return append(m.chain(leaf), n.id)
		}
	}
	for _, m := range n.group.members {
		if m.carries(leaf) {
			return append(m.chain(leaf), n.id)
		}
	}
	return []string{leaf.id, n.id}
}

// networkChanged drops what goes over the network that is not there any more.
func (n *node) networkChanged() {
	if n.group != nil || n.out == nil {
		return
	}
	if r, ok := n.outbound().(uni.Resetter); ok {
		r.Reset()
		return
	}
	if n.build == nil {
		return
	}
	fresh, err := n.build()
	if err != nil {
		return
	}
	n.mu.Lock()
	old := n.out
	n.out = fresh
	n.mu.Unlock()
	_ = old.Close()
}

func (n *node) close() {
	if n.group != nil {
		n.group.close()
	} else if n.out != nil {
		_ = n.outbound().Close()
	}
}

// ---------- groups ----------

type result struct {
	at    time.Time
	delay time.Duration // 0: there was no answer
}

type group struct {
	id, kind  string
	members   []*node
	first     *node // select: what the config says
	link      string
	interval  time.Duration
	better    time.Duration // so much faster another server has to be
	interrupt bool          // connections do not outlive the choice of another server
	log       *logger

	mu      sync.Mutex
	chosen  *node // select
	results map[*node]result
	best    *node // urltest: the one in use, a little better one does not replace it
	turn    int
	used    time.Time
	stop    context.CancelFunc // of the measuring; nil: nobody measures
	kick    chan struct{}
	closed  bool
}

// current is the chosen server or group.
func (g *group) current() *node {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.chosen
}

// choose takes another member; false: there is no such one.
func (g *group) choose(n *node) bool {
	if g.kind != kindSelect || !slices.Contains(g.members, n) {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.chosen = n
	return true
}

// now is the member in use, for people.
func (g *group) now() *node {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch g.kind {
	case kindSelect:
		return g.chosen
	case kindFastest:
		if g.best != nil {
			return g.best
		}
	}
	for _, m := range g.members {
		if g.results[m].delay > 0 {
			return m
		}
	}
	return g.members[0]
}

func (g *group) measured() bool { return g.kind != kindSelect && len(g.members) > 1 }

// touch says that the group is in use: only such ones are measured.
func (g *group) touch() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.used = time.Now()
	if !g.measured() || g.closed || g.stop != nil {
		return
	}
	var ctx context.Context
	ctx, g.stop = context.WithCancel(context.Background())
	g.kick = make(chan struct{}, 1)
	go g.watch(ctx, g.kick)
}

func (g *group) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed = true; g.stop != nil {
		g.stop()
	}
}

// inherit takes the results over from the group that was here before the change.
func (g *group) inherit(old *group) {
	old.mu.Lock()
	defer old.mu.Unlock()
	for _, m := range g.members {
		if r, ok := old.results[m]; ok {
			g.results[m] = r
		}
	}
	if slices.Contains(g.members, old.best) {
		g.best = old.best
	}
}

func (g *group) watch(ctx context.Context, kick chan struct{}) {
	for {
		g.measureAll(ctx)
		next := time.NewTimer(g.interval)
		select {
		case <-ctx.Done():
			next.Stop()
			return
		case <-next.C:
		case <-kick: // a server has failed: not at once, it may be the network
			next.Stop()
			if !pause(ctx, min(hurry, g.interval)) {
				return
			}
		}
		g.mu.Lock()
		if time.Since(g.used) > unused {
			g.stop()
			g.stop = nil
			g.mu.Unlock()
			return
		}
		g.mu.Unlock()
	}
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

func (g *group) measureAll(ctx context.Context) {
	room := make(chan struct{}, probesAtOnce)
	var wg sync.WaitGroup
	for _, m := range g.members {
		select {
		case room <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Go(func() {
			defer func() { <-room }()
			d, err := measure(ctx, m, g.link)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				g.log.debug("group ", g.id, ": ", m.id, " does not answer: ", err)
			}
			g.mu.Lock()
			g.results[m] = result{time.Now(), d}
			g.mu.Unlock()
		})
	}
	wg.Wait()
	if ctx.Err() == nil && g.kind == kindFastest {
		g.mu.Lock()
		before := g.best
		g.settle()
		now := g.best
		g.mu.Unlock()
		if now != before && now != nil {
			g.log.info("group ", g.id, ": the fastest is ", now.id)
		}
	}
}

// measure is the time until the answer to a small request.
func measure(ctx context.Context, via uni.Dialer, link string) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	t := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		to, err := uni.ParseTarget(addr)
		if err != nil {
			return nil, err
		}
		return via.DialTCP(ctx, to)
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, link, nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	resp, err := t.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return max(time.Since(start), 1), nil
}

// settle chooses the fastest server; under mu.
func (g *group) settle() {
	var fastest *node
	var least time.Duration
	for _, m := range g.members {
		if d := g.results[m].delay; d > 0 && (fastest == nil || d < least) {
			fastest, least = m, d
		}
	}
	if fastest == nil {
		return // nobody answers: it is probably the network
	}
	if d := g.results[g.best].delay; g.best == nil || d == 0 || d > least+max(g.better, 1) {
		g.best = fastest
	}
}

func (g *group) failed(m *node) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.measured() {
		return
	}
	g.results[m] = result{at: time.Now()}
	if g.best == m {
		g.best = nil
		g.settle()
	}
	select {
	case g.kick <- struct{}{}:
	default: // it knows, or nobody measures
	}
}

func score(key, id string) uint64 {
	h := fnv.New64a()
	_, _ = io.WriteString(h, key)
	_, _ = io.WriteString(h, "\x00")
	_, _ = io.WriteString(h, id)
	return h.Sum64()
}

// order says whom to try for this destination, the first one first.
func (g *group) order(to uni.Target) []*node {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.kind == kindSelect {
		return []*node{g.chosen}
	}
	var alive, unknown, dead []*node
	for _, m := range g.members {
		switch r, ok := g.results[m]; {
		case !ok:
			unknown = append(unknown, m)
		case r.delay > 0:
			alive = append(alive, m)
		default:
			dead = append(dead, m)
		}
	}
	switch g.kind {
	case kindFastest:
		slices.SortStableFunc(alive, func(a, b *node) int {
			switch {
			case a == g.best:
				return -1
			case b == g.best:
				return 1
			}
			return int(g.results[a].delay - g.results[b].delay)
		})
	case kindTurns:
		if n := len(alive); n > 0 {
			g.turn = (g.turn + 1) % n
			alive = append(slices.Clone(alive[g.turn:]), alive[:g.turn]...)
		}
	default:
		key := to.Name()
		slices.SortStableFunc(alive, func(a, b *node) int { return cmp.Compare(score(key, b.id), score(key, a.id)) })
	}
	return slices.Concat(alive, unknown, dead)
}

const mostAttempts = 4

// try goes from one server of the group to the next until one works.
func try[C io.Closer](ctx context.Context, g *group, to uni.Target, dial func(*node, context.Context, uni.Target) (C, *node, error)) (C, *node, error) {
	var none C
	g.touch()
	list := g.order(to)
	list = list[:min(len(list), mostAttempts)]
	var errs []error
	for i, m := range list {
		c, leaf, err := attempt(ctx, m, to, i < len(list)-1, dial)
		if err == nil {
			return c, leaf, nil
		}
		if ctx.Err() != nil {
			return none, nil, err
		}
		errs = append(errs, fmt.Errorf("%s: %w", m.id, err))
		if errors.Is(err, uni.ErrNoUDP) {
			continue
		}
		g.failed(m)
	}
	return none, nil, errors.Join(errs...)
}

func attempt[C io.Closer](ctx context.Context, m *node, to uni.Target, more bool, dial func(*node, context.Context, uni.Target) (C, *node, error)) (C, *node, error) {
	if more {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, attemptTimeout)
		defer cancel()
	}
	return dial(m, ctx, to)
}
