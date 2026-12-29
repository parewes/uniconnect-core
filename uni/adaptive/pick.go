package adaptive

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Service is what is to be got through.
type Service struct {
	ID     string
	Probes []string // links that have to open: all of them, one alone says little; none: nothing can be checked, see blind
	Quic   bool     // the sites are also there over QUIC
	Voice  bool     // calls
}

// Limits keep the search short and rare.
type Limits struct {
	Probe    time.Duration   // one attempt
	Total    time.Duration   // the whole search for a service
	Rest     []time.Duration // after a search that has found nothing
	Own      int             // so many new strategies are made if the ready ones do not help; negative: none
	Failures int             // so many connections in a row fail before the search starts by itself
	Within   time.Duration
}

var defaults = Limits{Probe: 4 * time.Second, Total: 150 * time.Second, Own: 20, Rest: []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour},
	Failures: 3, Within: 2 * time.Minute}

// offlineRest: without internet every connection fails, that is no reason to search all the time.
const offlineRest = 30 * time.Second

// Env is what the search needs from the program around it.
type Env struct {
	// Try opens a link. test has to be called with the local port of the connection before anything is sent over it. An
	// error that is errUnfit says that the strategy does not suit this machine.
	Try func(ctx context.Context, part, link string, test func(network string, port uint16)) error
	// Network names the network this machine is in: what works differs between them.
	Network func() string
	// Control are links nobody blocks: if they do not open either, there is no internet.
	Control []string
	// Offline is called when not even Control opens: it may be the module itself that is in the way.
	Offline func()
	Log     func(string)
}

// The results of a search.
const (
	StateFree    = "free"    // everything opens without tricks
	StateFound   = "found"   // everything opens with the strategy
	StatePartial = "partial" // more opens than without it, but not everything
	StateNothing = "nothing" // nothing has helped
	StateOffline = "offline" // there is no internet
	StateSet     = "set"     // chosen without a check: a call cannot be checked without a call
	StateReady   = "ready"   // cannot be checked, and nothing has failed: packets are left alone until connections begin to fail
)

// Result of the search for one part of a service.
type Result struct {
	State    string   `json:"state"`
	Strategy string   `json:"strategy,omitempty"`
	Name     string   `json:"name,omitempty"`
	Open     int      `json:"open"`
	Of       int      `json:"of"`
	Before   int      `json:"before"` // how many opened without tricks
	Attempts int      `json:"attempts"`
	Known    bool     `json:"known,omitempty"` // it was remembered for this network
	New      bool     `json:"new,omitempty"`   // it was made just now, see invent.go
	Skipped  []string `json:"skipped,omitempty"`
	Seconds  float64  `json:"seconds"`
	Error    string   `json:"error,omitempty"` // of the last attempt that failed
}

// Status is what the program shows about a service.
type Status struct {
	Service   string            `json:"service"`
	Network   string            `json:"network"`
	Searching bool              `json:"searching"`
	Parts     map[string]Result `json:"parts"`
	Treated   int               `json:"treated"` // connections that were changed
	Failures  int               `json:"failures"`
	At        time.Time         `json:"at,omitzero"`
}

// Picker finds strategies and remembers them.
type Picker struct {
	engine *Engine
	env    Env
	limits Limits
	store  *Store

	one      sync.Mutex // one search at a time, whatever the service
	random   *rand.Rand // under one
	mu       sync.Mutex
	services map[string]*picked
	order    []string
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

type picked struct {
	Service
	status   Status
	failed   int
	since    time.Time
	misses   int
	notUntil time.Time
	running  bool
	failing  bool // the search has begun because connections fail
}

func NewPicker(e *Engine, env Env, store *Store, list []Service, limits Limits) *Picker {
	limits.Probe, limits.Total = cmp.Or(limits.Probe, defaults.Probe), cmp.Or(limits.Total, defaults.Total)
	limits.Own = max(0, cmp.Or(limits.Own, defaults.Own))
	limits.Failures, limits.Within = cmp.Or(limits.Failures, defaults.Failures), cmp.Or(limits.Within, defaults.Within)
	if len(limits.Rest) == 0 {
		limits.Rest = defaults.Rest
	}
	if env.Log == nil {
		env.Log = func(string) {}
	}
	p := &Picker{engine: e, env: env, limits: limits, store: store, services: map[string]*picked{}, random: rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	for _, s := range list {
		p.services[s.ID] = &picked{Service: s, status: Status{Service: s.ID, Parts: map[string]Result{}}}
		p.order = append(p.order, s.ID)
	}
	return p
}

func (p *Picker) Close() {
	p.mu.Lock() // no search begins after this
	p.cancel()
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *Picker) background(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() == nil {
		p.wg.Go(f)
	}
}

// Enter is called at the start and whenever the network changes: what is remembered for the network is set at once, and
// then checked.
func (p *Picker) Enter() {
	network := p.env.Network()
	for _, id := range p.order {
		s := p.services[id]
		for _, part := range s.parts() {
			how, _ := p.store.get(network, id, part)
			if len(s.Probes) == 0 && part != Voice { // see blind
				how = ""
			}
			p.engine.Set(id, part, findOwn(p.strategies(part), how))
		}
		p.mu.Lock()
		s.failed, s.misses, s.notUntil = 0, 0, time.Time{}
		p.mu.Unlock()
		p.background(func() { _, _ = p.search(p.ctx, s, false) })
	}
}

func (s *Service) parts() []string {
	parts := []string{Web}
	if s.Quic {
		parts = append(parts, Quic)
	}
	if s.Voice {
		parts = append(parts, Voice)
	}
	return parts
}

func findOwn(list []*Strategy, id string) *Strategy {
	for _, s := range list {
		if s.ID == id {
			return s
		}
	}
	return nil
}

func strategies(part string) []Strategy {
	switch part {
	case Quic:
		return quicStrategies
	case Voice:
		return []Strategy{voiceStrategy}
	}
	return tcpStrategies
}

// Report tells how a connection of the service has ended: ok if anything came from the server. Several failures in a row
// start a search.
func (p *Picker) Report(service string, ok bool) {
	p.mu.Lock()
	s := p.services[service]
	if s == nil {
		p.mu.Unlock()
		return
	}
	now := time.Now()
	if ok {
		s.failed = 0
		p.mu.Unlock()
		return
	}
	if s.failed == 0 || now.Sub(s.since) > p.limits.Within {
		s.failed, s.since = 0, now
	}
	s.failed++
	start := s.failed >= p.limits.Failures && !s.running && now.After(s.notUntil)
	if start {
		s.failed, s.failing = 0, true
	}
	p.mu.Unlock()
	if start {
		p.env.Log("adaptive: " + service + " does not open any more, looking for another way")
		p.background(func() { _, _ = p.search(p.ctx, s, false) })
	}
}

var errBusy = errors.New("adaptive: the search is running already")

// Pick searches now, whatever the pauses: the user has asked for it.
func (p *Picker) Pick(ctx context.Context, service string) (Status, error) {
	s := p.services[service]
	if s == nil {
		return Status{}, fmt.Errorf("adaptive: %q is not among the services", service)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(p.ctx, cancel)
	defer stop()
	return p.search(ctx, s, true)
}

// Status of all services.
func (p *Picker) Status() []Status {
	out := make([]Status, 0, len(p.order))
	for _, id := range p.order {
		out = append(out, p.status(p.services[id]))
	}
	return out
}

func (p *Picker) status(s *picked) Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := s.status
	st.Searching, st.Failures, st.Treated = s.running, s.failed, p.engine.Treated(s.ID)
	st.Parts = map[string]Result{}
	for k, v := range s.status.Parts {
		st.Parts[k] = v
	}
	return st
}

func (p *Picker) search(ctx context.Context, s *picked, asked bool) (Status, error) {
	p.mu.Lock()
	if s.running {
		p.mu.Unlock()
		return p.status(s), errBusy
	}
	s.running = true
	failing := s.failing
	s.failing = false
	p.mu.Unlock()
	p.one.Lock()
	defer p.one.Unlock()
	defer func() {
		p.mu.Lock()
		s.running = false
		p.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(ctx, p.limits.Total)
	defer cancel()
	network := p.env.Network()
	good, offline := true, false
	for _, part := range s.parts() {
		var r Result
		if len(s.Probes) == 0 && part != Voice {
			r = p.blind(network, &s.Service, part, asked || failing)
		} else {
			r = p.part(ctx, network, &s.Service, part, asked)
		}
		if p.ctx.Err() != nil {
			return p.status(s), p.ctx.Err()
		}
		good = good && r.State != StateNothing && r.State != StatePartial
		p.mu.Lock()
		s.status.Network, s.status.At = network, time.Now()
		s.status.Parts[part] = r
		p.mu.Unlock()
		p.env.Log("adaptive: " + s.ID + ", " + part + ": " + r.String())
		if offline = r.State == StateOffline; offline {
			if p.env.Offline != nil {
				p.env.Offline()
			}
			break
		}
	}
	p.mu.Lock()
	if offline {
		s.notUntil = time.Now().Add(offlineRest)
	} else if good {
		s.misses = 0
	} else {
		s.notUntil = time.Now().Add(p.limits.Rest[min(s.misses, len(p.limits.Rest)-1)])
		s.misses++
	}
	p.mu.Unlock()
	return p.status(s), nil
}

func (r Result) String() string {
	switch r.State {
	case StateFree:
		return "opens without tricks"
	case StateFound:
		return fmt.Sprintf("%s (%s), attempts: %d, %.1f s", r.Strategy, r.Name, r.Attempts, r.Seconds)
	case StatePartial:
		return fmt.Sprintf("%s (%s) opens %d of %d, %d without it", r.Strategy, r.Name, r.Open, r.Of, r.Before)
	case StateOffline:
		return "there is no internet, the search is put off: " + r.Error
	case StateSet:
		return r.Strategy + " (" + r.Name + "), cannot be checked"
	case StateReady:
		return "cannot be checked, nothing is changed until connections fail"
	}
	return fmt.Sprintf("nothing has helped, attempts: %d; perhaps it is blocked by addresses: %s", r.Attempts, r.Error)
}

// part finds how to open one part of a service, and sets it.
func (p *Picker) part(ctx context.Context, network string, s *Service, part string, asked bool) (r Result) {
	begun := time.Now()
	defer func() { r.Seconds = time.Since(begun).Seconds() }()
	if part == Voice {
		p.engine.Set(s.ID, part, &voiceStrategy)
		return Result{State: StateSet, Strategy: voiceStrategy.ID, Name: voiceStrategy.Name}
	}
	links := s.Probes
	if part == Quic && len(links) > 1 {
		links = links[:1]
	}
	r.Of = len(links)
	list := p.strategies(part)
	try := func(how *Strategy) (open int, err error) {
		r.Attempts++
		return p.try(ctx, s.ID, part, links, how)
	}
	done := func(how *Strategy, state string, open int) Result {
		r.State, r.Open = state, open
		if how != nil {
			r.Strategy, r.Name = how.ID, how.Name
		}
		p.engine.Set(s.ID, part, how)
		if state == StateFree || state == StateFound {
			p.store.put(network, s.ID, part, r.Strategy)
		}
		return r
	}

	// what has worked here before
	id, known := p.store.get(network, s.ID, part)
	remembered := findOwn(list, id)
	if known && (remembered != nil || id == "") {
		open, _ := try(remembered)
		if open == r.Of {
			r.Known = true
			if remembered == nil {
				return done(nil, StateFree, open)
			}
			return done(remembered, StateFound, open)
		}
		if remembered == nil {
			r.Before = open
		}
	}
	// is it blocked at all, and is there a network
	if !known || remembered != nil {
		open, err := try(nil)
		if r.Before = open; open == r.Of {
			return done(nil, StateFree, open)
		}
		if err != nil {
			r.Error = err.Error()
		}
	}
	if r.Before == 0 && len(p.env.Control) > 0 && part == Web {
		if open, err := p.try(ctx, "", part, p.env.Control, nil); open == 0 {
			if err != nil {
				r.Error = err.Error()
			}
			r.State = StateOffline
			return r
		}
	}
	// one after another, the ones that have helped somewhere first
	var best *Strategy
	most := r.Before
	order := make([]*Strategy, 0, len(list))
	for _, how := range list {
		if how != remembered {
			order = append(order, how)
		}
	}
	slices.SortStableFunc(order, func(a, b *Strategy) int { return p.store.wins(b.ID) - p.store.wins(a.ID) })
	if i := slices.IndexFunc(order, func(s *Strategy) bool { return s.Refuse }); i >= 0 { // the last resort stays the last
		order = append(slices.Delete(slices.Clone(order), i, i+1), order[i])
	}
	for _, how := range order {
		if ctx.Err() != nil {
			break
		}
		if how.Refuse {
			return done(how, StateFound, 0)
		}
		open, err := try(how)
		if errors.Is(err, errUnfit) {
			r.Skipped = append(r.Skipped, how.ID)
			continue
		}
		if err != nil {
			r.Error = err.Error()
		}
		if open == r.Of { // once more: a box on the way may miss a connection now and then
			if open, err = try(how); open == r.Of {
				p.store.win(how.ID)
				r.Error = ""
				return done(how, StateFound, open)
			}
		}
		if open > most {
			best, most = how, open
		}
	}
	// None of them: make new ones. Each is tried on the links of the service, the one that has opened more is what the next ones
	// are made like.
	tried := map[string]bool{}
	for _, how := range list {
		tried[how.mark()] = true
	}
	for n := 0; n < p.limits.Own && ctx.Err() == nil; n++ {
		fresh := invent(p.random, part, best)
		if tried[fresh.ID] {
			continue
		}
		tried[fresh.ID] = true
		open, err := try(&fresh)
		if err != nil && !errors.Is(err, errUnfit) {
			r.Error = err.Error()
		}
		if open == r.Of {
			if open, _ = try(&fresh); open == r.Of {
				p.store.keep(&fresh, part, s.ID)
				p.store.win(fresh.ID)
				r.Error, r.New = "", true
				return done(&fresh, StateFound, open)
			}
		}
		if open > most {
			best, most = &fresh, open
		}
	}
	if best != nil {
		if strings.HasPrefix(best.ID, "own-") {
			p.store.keep(best, part, s.ID)
		}
		return done(best, StatePartial, most)
	}
	if asked || !known { // nothing helps: do not change packets in vain
		p.engine.Set(s.ID, part, nil)
	}
	r.State, r.Open = StateNothing, r.Before
	return r
}

// blind chooses for a service that has no links to check, a game for example. As long as its connections work, its packets are left
// alone: it may not be blocked at all. When they fail, or the owner asks, it gets what has worked for it here or has helped other
// services most, and then the next one.
func (p *Picker) blind(network string, s *Service, part string, next bool) Result {
	if !next {
		p.engine.Set(s.ID, part, nil)
		return Result{State: StateReady}
	}
	var order []*Strategy
	for _, how := range p.strategies(part) {
		if !how.Refuse {
			order = append(order, how)
		}
	}
	if len(order) == 0 {
		p.engine.Set(s.ID, part, nil)
		return Result{State: StateNothing}
	}
	slices.SortStableFunc(order, func(a, b *Strategy) int { return p.store.wins(b.ID) - p.store.wins(a.ID) })
	id, known := p.store.get(network, s.ID, part)
	at := slices.IndexFunc(order, func(how *Strategy) bool { return how.ID == id })
	known = known && at >= 0
	if now := p.engine.Strategy(s.ID, part); now != nil { // it is in use and does not help
		at = (slices.IndexFunc(order, func(how *Strategy) bool { return how.ID == now.ID }) + 1) % len(order)
		known = false
	} else if !known {
		at = 0
	}
	how := order[at]
	p.engine.Set(s.ID, part, how)
	p.store.put(network, s.ID, part, how.ID)
	return Result{State: StateSet, Strategy: how.ID, Name: how.Name, Known: known}
}

var errUnfit = errors.New("adaptive: the strategy does not suit this machine")

// try opens the links at once and counts those that have opened.
func (p *Picker) try(ctx context.Context, service, part string, links []string, how *Strategy) (open int, err error) {
	type answer struct{ err error }
	answers := make(chan answer, len(links))
	for _, link := range links {
		go func() {
			ctx, cancel := context.WithTimeout(ctx, p.limits.Probe)
			defer cancel()
			ctx, stop := context.WithCancelCause(ctx)
			defer stop(nil)
			var network string
			var port uint16
			err := p.env.Try(ctx, part, link, func(n string, local uint16) {
				network, port = n, local
				p.engine.test(n, local, service, how, func() { stop(errUnfit) })
			})
			if port != 0 {
				p.engine.Forget(network, port)
			}
			if err != nil && errors.Is(context.Cause(ctx), errUnfit) {
				err = errUnfit
			} else if err != nil {
				err = fmt.Errorf("%s: %w", link, err)
			}
			answers <- answer{err}
		}()
	}
	for range links {
		if a := <-answers; a.err == nil {
			open++
		} else if err == nil || errors.Is(a.err, errUnfit) {
			err = a.err
		}
	}
	return
}

// ---------- memory ----------

// Store remembers what has worked in which network. Without a path it lives as long as the program.
type Store struct {
	path string
	mu   sync.Mutex
	d    memory
}

type memory struct {
	// network → service → part → strategy; an empty one: opens without tricks
	Networks map[string]map[string]map[string]memorized `json:"networks"`
	Wins     map[string]int                             `json:"wins"`
	Own      []Own                                      `json:"own,omitempty"`
}

type memorized struct {
	Strategy string    `json:"strategy"`
	At       time.Time `json:"at"`
}

const maxNetworks = 50

// OpenStore reads the file; a damaged one is the same as none: everything in it can be found again.
func OpenStore(path string) *Store {
	s := &Store{path: path}
	if path != "" {
		if b, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(b, &s.d)
		}
	}
	if s.d.Networks == nil {
		s.d.Networks = map[string]map[string]map[string]memorized{}
	}
	if s.d.Wins == nil {
		s.d.Wins = map[string]int{}
	}
	return s
}

func (s *Store) get(network, service, part string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.d.Networks[network][service][part]
	return r.Strategy, ok
}

func (s *Store) wins(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.d.Wins[id]
}

func (s *Store) win(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d.Wins[id]++
}

func (s *Store) put(network, service, part, strategy string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.d.Networks[network]
	if n == nil {
		n = map[string]map[string]memorized{}
		s.d.Networks[network] = n
	}
	if n[service] == nil {
		n[service] = map[string]memorized{}
	}
	n[service][part] = memorized{strategy, time.Now().UTC().Truncate(time.Second)}
	for len(s.d.Networks) > maxNetworks {
		s.forgetOldest()
	}
	s.save()
}

func (s *Store) forgetOldest() {
	var oldest string
	var at time.Time
	for name, services := range s.d.Networks {
		var last time.Time
		for _, parts := range services {
			for _, r := range parts {
				if r.At.After(last) {
					last = r.At
				}
			}
		}
		if oldest == "" || last.Before(at) {
			oldest, at = name, last
		}
	}
	delete(s.d.Networks, oldest)
}

func (s *Store) save() {
	if s.path == "" {
		return
	}
	b, err := json.MarshalIndent(&s.d, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.path), 0o755)
	fresh := s.path + ".new" // first beside, then in place: a power cut leaves a whole file
	if os.WriteFile(fresh, b, 0o600) == nil {
		_ = os.Rename(fresh, s.path)
	}
}
