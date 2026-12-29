// Package dns finds the addresses of names the way the connections themselves go: every service has a profile (which
// servers, which kind of addresses), and its questions take the route of the service. So no other server learns the name,
// and the answer suits the country the connection comes from.
package dns

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// Server is "https://dns.google/dns-query", "tls://1.1.1.1", "tcp://…", "udp://…" or a bare address. With IP the name of
// the server does not have to be found first.
type Server struct {
	URL string   `json:"url"`
	IP  []string `json:"ip,omitempty"`
}

func (s *Server) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		return json.Unmarshal(b, &s.URL)
	}
	type plain Server
	return json.Unmarshal(b, (*plain)(s))
}

// Which addresses a profile gives.
const (
	Both    = ""        // whatever there is
	Prefer4 = "prefer4" // IPv6 only for names without IPv4
	Prefer6 = "prefer6"
	Only4   = "only4"
	Only6   = "only6"
)

// System is the profile of the resolver of the system.
const System = "system"

type Profile struct {
	ID      string   `json:"id"`
	Servers []Server `json:"servers"`       // the first that answers
	Via     string   `json:"via,omitempty"` // a server, a group or "direct"; empty: the route of whatever asks
	IP      string   `json:"ip,omitempty"`
	MinTTL  int      `json:"min_ttl,omitempty"` // seconds
	MaxTTL  int      `json:"max_ttl,omitempty"`
}

type Config struct {
	Profiles []Profile `json:"profiles,omitempty"`
	// Default is for everything that goes through a server and has no profile of its own; empty: "cloudflare".
	Default string `json:"default,omitempty"`
	// Direct is for what goes past the servers; empty: "system".
	Direct string `json:"direct,omitempty"`
	// Local are names the system knows better, with everything below them: "corp.example". The usual ones (nas, *.local,
	// *.lan, addresses of the local network) are known already.
	Local route.List            `json:"local,omitempty"`
	Hosts map[string]route.List `json:"hosts,omitempty"`
}

// Profiles that need no config. One with the same id in the config replaces them.
var ready = []Profile{
	{ID: "cloudflare", Servers: []Server{{URL: "https://1.1.1.1/dns-query"}, {URL: "https://1.0.0.1/dns-query"}}},
	{ID: "google", Servers: []Server{{URL: "https://8.8.8.8/dns-query"}, {URL: "https://8.8.4.4/dns-query"}}},
	{ID: "quad9", Servers: []Server{{URL: "https://9.9.9.9/dns-query"}, {URL: "https://149.112.112.112/dns-query"}}},
}

// Env is what the resolver needs from the program around it.
type Env struct {
	// Dial gives the way to the servers for a route: "direct", a server or a group.
	Dial func(route string) (uni.Dialer, error)
	// System asks the resolver of the system.
	System  func(ctx context.Context, q *mdns.Msg) (*mdns.Msg, error)
	RootCAs *x509.CertPool
}

const (
	serverTimeout = 5 * time.Second
	totalTimeout  = 10 * time.Second
	hurry         = 1500 * time.Millisecond // no answer for so long: the next server is asked as well
	maxNegative   = 5 * time.Minute
	cacheSize     = 4096
	blockedTTL    = 10
)

type Resolver struct {
	cfg      Config
	env      Env
	profiles map[string]*Profile
	hosts    map[string][]netip.Addr

	mu     sync.Mutex
	ways   map[way]*upstream
	cache  map[key]entry
	calls  map[key]*call
	ctx    context.Context
	cancel context.CancelFunc
}

// way is a profile over a route: the same servers over another one are other connections and may give other answers.
type way struct{ profile, via string }

type key struct {
	way
	name     string
	typ      uint16
	dnssec   bool
	checking bool
}

type entry struct {
	r       *mdns.Msg
	stored  time.Time
	expires time.Time
}

type call struct {
	done chan struct{}
	r    *mdns.Msg
	err  error
}

// New checks the config; nothing is dialed. known says whether there is such a server or group.
func New(cfg Config, env Env, known func(route string) bool) (*Resolver, error) {
	r := &Resolver{cfg: cfg, env: env, profiles: map[string]*Profile{}, hosts: map[string][]netip.Addr{},
		ways: map[way]*upstream{}, cache: map[key]entry{}, calls: map[key]*call{}}
	if r.cfg.Default == "" {
		r.cfg.Default = "cloudflare"
	}
	if r.cfg.Direct == "" {
		r.cfg.Direct = System
	}
	for i := range ready {
		r.profiles[ready[i].ID] = &ready[i]
	}
	seen := map[string]bool{}
	for i := range cfg.Profiles {
		p := &cfg.Profiles[i]
		switch {
		case p.ID == "" || seen[p.ID] || slices.Contains([]string{System, route.Block, "hosts"}, p.ID):
			return nil, fmt.Errorf("dns: profile %d: empty, reserved or repeated id %q", i+1, p.ID)
		case len(p.Servers) == 0:
			return nil, fmt.Errorf("dns: profile %s has no servers", p.ID)
		case !slices.Contains([]string{Both, Prefer4, Prefer6, Only4, Only6}, p.IP):
			return nil, fmt.Errorf("dns: profile %s: ip is prefer4, prefer6, only4 or only6, not %q", p.ID, p.IP)
		case p.Via != "" && p.Via != route.Direct && known != nil && !known(p.Via):
			return nil, fmt.Errorf("dns: profile %s: there is no server or group %q", p.ID, p.Via)
		}
		for _, s := range p.Servers {
			if _, err := newClient(s, nil, nil); err != nil {
				return nil, fmt.Errorf("dns: profile %s: %w", p.ID, err)
			}
		}
		seen[p.ID] = true
		r.profiles[p.ID] = p
	}
	for _, id := range []string{r.cfg.Default, r.cfg.Direct} {
		if err := r.Check(id); err != nil {
			return nil, err
		}
	}
	for name, list := range cfg.Hosts {
		for _, s := range list {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("dns: hosts: %s: %q is not an address", name, s)
			}
			r.hosts[route.Host(name)] = append(r.hosts[route.Host(name)], a.Unmap())
		}
	}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	return r, nil
}

// Check says whether there is such a profile.
func (r *Resolver) Check(profile string) error {
	if profile != System && r.profiles[profile] == nil {
		return fmt.Errorf("dns: there is no profile %q", profile)
	}
	return nil
}

func (r *Resolver) Close() error {
	r.cancel()
	r.Reset()
	return nil
}

// Reset drops the connections to the servers and the answers: the network has changed.
func (r *Resolver) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, u := range r.ways {
		for _, c := range u.clients {
			c.reset()
		}
	}
	r.cache = map[key]entry{}
}

// Plan says who will answer the question of a connection that goes by d: the profile and the route to its servers.
func (r *Resolver) Plan(name string, d route.Decision) (profile, via string) {
	name = route.Host(name)
	chosen := d.DNS != "" && (d.Level == route.LevelAddress || d.Level == route.LevelPriority) // the user has named this site
	if r.hosts[name] != nil {
		return "hosts", ""
	}
	if !chosen && r.local(name) {
		return System, ""
	}
	if d.Route == route.Block {
		return route.Block, ""
	}
	profile = d.DNS
	if profile == "" {
		if profile = r.cfg.Default; d.Route == route.Direct {
			profile = r.cfg.Direct
		}
	}
	if profile == System {
		return System, ""
	}
	if via = r.profiles[profile].Via; via == "" {
		via = d.Route
	}
	return profile, via
}

var localZones = []string{"local", "lan", "localhost", "localdomain", "internal", "home.arpa", "intranet",
	"10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa", "127.in-addr.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa",
	"c.f.ip6.arpa", "d.f.ip6.arpa"}

func (r *Resolver) local(name string) bool {
	if name != "" && !strings.Contains(name, ".") { // nas, printer
		return true
	}
	below := func(zone string) bool { return name == zone || strings.HasSuffix(name, "."+zone) }
	if slices.ContainsFunc(localZones, below) || slices.ContainsFunc(r.cfg.Local, func(z string) bool { return below(route.Host(strings.TrimPrefix(z, "*."))) }) {
		return true
	}
	if rest, ok := strings.CutSuffix(name, ".172.in-addr.arpa"); ok { // 172.16.0.0/12
		n := rest[strings.LastIndexByte(rest, '.')+1:]
		return len(n) == 2 && n >= "16" && n <= "31"
	}
	return false
}

func reply(q *mdns.Msg, rcode int, answer ...mdns.RR) *mdns.Msg {
	r := (&mdns.Msg{}).SetRcode(q, rcode)
	r.RecursionAvailable = true
	r.Answer = answer
	return r
}

func addressRecords(q mdns.Question, list []netip.Addr, ttl uint32) (out []mdns.RR) {
	for _, a := range list {
		h := mdns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: mdns.ClassINET, Ttl: ttl}
		switch {
		case q.Qtype == mdns.TypeA && a.Is4():
			out = append(out, &mdns.A{Hdr: h, A: a.AsSlice()})
		case q.Qtype == mdns.TypeAAAA && a.Is6():
			out = append(out, &mdns.AAAA{Hdr: h, AAAA: a.AsSlice()})
		}
	}
	return
}

// Exchange answers q for a connection that goes by d.
func (r *Resolver) Exchange(ctx context.Context, q *mdns.Msg, d route.Decision) (*mdns.Msg, error) {
	if len(q.Question) != 1 {
		return reply(q, mdns.RcodeFormatError), nil
	}
	name := route.Host(q.Question[0].Name)
	profile, via := r.Plan(name, d)
	return r.by(ctx, q, profile, via)
}

// Ask answers q with the servers of a profile, whatever the name is: the rules have been looked at by whoever asks.
func (r *Resolver) Ask(ctx context.Context, q *mdns.Msg, profile string) (*mdns.Msg, error) {
	if len(q.Question) != 1 {
		return reply(q, mdns.RcodeFormatError), nil
	}
	via := ""
	if p := r.profiles[profile]; p != nil {
		if via = p.Via; via == "" {
			via = route.Direct
		}
	} else if profile != System && profile != route.Block {
		return nil, fmt.Errorf("dns: there is no profile %q", profile)
	}
	return r.by(ctx, q, profile, via)
}

func (r *Resolver) by(ctx context.Context, q *mdns.Msg, profile, via string) (*mdns.Msg, error) {
	question := q.Question[0]
	name := route.Host(question.Name)
	switch profile {
	case "hosts":
		return reply(q, mdns.RcodeSuccess, addressRecords(question, r.hosts[name], 60)...), nil
	case route.Block: // no address at all: programs give up at once
		out := reply(q, mdns.RcodeNameError)
		out.Ns = []mdns.RR{&mdns.SOA{Hdr: mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: blockedTTL}, Ns: "blocked.",
			Mbox: "blocked.", Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: blockedTTL}}
		return out, nil
	case System:
		if r.env.System == nil {
			return nil, errors.New("dns: there is no resolver of the system")
		}
		return r.env.System(ctx, q)
	}
	p := r.profiles[profile]
	switch {
	case p.IP == Only4 && question.Qtype == mdns.TypeAAAA, p.IP == Only6 && question.Qtype == mdns.TypeA:
		return reply(q, mdns.RcodeSuccess), nil
	case p.IP == Prefer4 && question.Qtype == mdns.TypeAAAA:
		return r.unless(ctx, q, p, via, mdns.TypeA)
	case p.IP == Prefer6 && question.Qtype == mdns.TypeA:
		return r.unless(ctx, q, p, via, mdns.TypeAAAA)
	}
	out, err := r.ask(ctx, q, p, via)
	if err == nil && question.Qtype == mdns.TypeHTTPS {
		out = hints(out, p.IP)
	}
	return out, err
}

// unless answers q with nothing if the name has addresses of the better kind.
func (r *Resolver) unless(ctx context.Context, q *mdns.Msg, p *Profile, via string, better uint16) (*mdns.Msg, error) {
	other := q.Copy()
	other.Question[0].Qtype = better
	found := make(chan bool, 1)
	go func() {
		a, err := r.ask(ctx, other, p, via)
		found <- err == nil && slices.ContainsFunc(a.Answer, func(x mdns.RR) bool { return x.Header().Rrtype == better })
	}()
	out, err := r.ask(ctx, q, p, via)
	if <-found {
		return reply(q, mdns.RcodeSuccess), nil
	}
	return out, err
}

// hints takes the addresses of the unwanted kind out of HTTPS records: browsers use them without asking for A or AAAA.
func hints(r *mdns.Msg, ip string) *mdns.Msg {
	var drop mdns.SVCBKey
	switch ip {
	case Only4, Prefer4:
		drop = mdns.SVCB_IPV6HINT
	case Only6, Prefer6:
		drop = mdns.SVCB_IPV4HINT
	default:
		return r
	}
	for _, a := range r.Answer {
		if h, ok := a.(*mdns.HTTPS); ok {
			h.Value = slices.DeleteFunc(slices.Clone(h.Value), func(v mdns.SVCBKeyValue) bool { return v.Key() == drop })
		}
	}
	return r
}

// ask takes the answer from the cache or from the servers. Equal questions at the same time are asked once.
func (r *Resolver) ask(ctx context.Context, q *mdns.Msg, p *Profile, via string) (*mdns.Msg, error) {
	question := q.Question[0]
	k := key{way: way{p.ID, via}, name: route.Host(question.Name), typ: question.Qtype, checking: q.CheckingDisabled}
	if o := q.IsEdns0(); o != nil {
		k.dnssec = o.Do()
	}
	r.mu.Lock()
	if e, ok := r.cache[k]; ok {
		if now := time.Now(); now.Before(e.expires) {
			r.mu.Unlock()
			return fit(e.r, q, uint32(now.Sub(e.stored)/time.Second)), nil
		}
		delete(r.cache, k)
	}
	c := r.calls[k]
	if c == nil {
		c = &call{done: make(chan struct{})}
		r.calls[k] = c
		go r.run(k, c, clean(q), p, via)
	}
	r.mu.Unlock()
	select {
	case <-c.done:
		if c.err != nil {
			return nil, c.err
		}
		return fit(c.r, q, 0), nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

// clean is the question without anything that tells about who asks.
func clean(q *mdns.Msg) *mdns.Msg {
	out := q.Copy()
	out.Id = mdns.Id()
	out.RecursionDesired = true
	if o := out.IsEdns0(); o != nil {
		o.Option = nil
	}
	return out
}

// fit makes an answer to q out of a stored one that is so many seconds old.
func fit(stored, q *mdns.Msg, age uint32) *mdns.Msg {
	r := stored.Copy()
	r.Id = q.Id
	r.Question = slices.Clone(q.Question) // programs check the case of the letters
	if q.IsEdns0() == nil {               // only for those who speak it
		r.Extra = slices.DeleteFunc(r.Extra, func(x mdns.RR) bool { return x.Header().Rrtype == mdns.TypeOPT })
	}
	if age > 0 {
		for _, list := range [][]mdns.RR{r.Answer, r.Ns, r.Extra} {
			for _, x := range list {
				if h := x.Header(); h.Rrtype != mdns.TypeOPT {
					h.Ttl -= min(age, h.Ttl)
				}
			}
		}
	}
	return r
}

func (r *Resolver) run(k key, c *call, q *mdns.Msg, p *Profile, via string) {
	ctx, cancel := context.WithTimeout(r.ctx, totalTimeout)
	defer cancel()
	u, err := r.upstream(k.way, p)
	if err == nil {
		c.r, err = u.exchange(ctx, q)
	}
	if err != nil {
		c.r, c.err = nil, fmt.Errorf("dns: %s via %s: %w", p.ID, via, err)
	}
	r.mu.Lock()
	delete(r.calls, k)
	if err == nil {
		if ttl := p.ttl(c.r); ttl > 0 {
			r.store(k, c.r, ttl)
		}
	}
	r.mu.Unlock()
	close(c.done)
}

// ttl is how long an answer may be kept; its records are changed to say the same.
func (p *Profile) ttl(m *mdns.Msg) time.Duration {
	ttl := uint32(0)
	switch {
	case m.Truncated || m.Rcode != mdns.RcodeSuccess && m.Rcode != mdns.RcodeNameError:
		return 0
	case m.Rcode == mdns.RcodeSuccess && len(m.Answer) > 0:
		ttl = ^uint32(0)
		for _, x := range m.Answer {
			ttl = min(ttl, x.Header().Ttl)
		}
		if p.MinTTL > 0 {
			ttl = max(ttl, uint32(p.MinTTL))
		}
		if p.MaxTTL > 0 {
			ttl = min(ttl, uint32(p.MaxTTL))
		}
		for _, x := range m.Answer {
			x.Header().Ttl = ttl
		}
		return time.Duration(ttl) * time.Second
	}
	for _, x := range m.Ns { // there is no such name or address: the SOA says for how long
		if s, ok := x.(*mdns.SOA); ok {
			return min(time.Duration(min(s.Hdr.Ttl, s.Minttl))*time.Second, maxNegative)
		}
	}
	return 0
}

// store is called under mu.
func (r *Resolver) store(k key, m *mdns.Msg, ttl time.Duration) {
	now := time.Now()
	if len(r.cache) >= cacheSize {
		for x, e := range r.cache {
			if now.After(e.expires) {
				delete(r.cache, x)
			}
		}
		for x := range r.cache { // still full: any, the order of a map is random
			if len(r.cache) < cacheSize {
				break
			}
			delete(r.cache, x)
		}
	}
	r.cache[k] = entry{m, now, now.Add(ttl)}
}

// ---------- the servers of a profile over one route ----------

type upstream struct {
	clients []client
	mu      sync.Mutex
	good    int // the server that has answered last
}

func (r *Resolver) upstream(w way, p *Profile) (*upstream, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if u := r.ways[w]; u != nil {
		return u, nil
	}
	via, err := r.env.Dial(w.via)
	if err != nil {
		return nil, err
	}
	u := &upstream{}
	for _, s := range p.Servers {
		c, err := newClient(s, via, r.env.RootCAs)
		if err != nil {
			return nil, err
		}
		u.clients = append(u.clients, c)
	}
	r.ways[w] = u
	return u, nil
}

// exchange asks the server that has answered last, and the next ones if it refuses or takes too long. The first good
// answer is taken. All of them are asked over the same route: there is no way around it.
func (u *upstream) exchange(ctx context.Context, q *mdns.Msg) (*mdns.Msg, error) {
	type result struct {
		r   *mdns.Msg
		err error
		i   int
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	u.mu.Lock()
	first := u.good
	u.mu.Unlock()
	results := make(chan result, len(u.clients))
	started, waiting := 0, 0
	start := func() {
		i := (first + started) % len(u.clients)
		started++
		waiting++
		go func() {
			ctx, cancel := context.WithTimeout(ctx, serverTimeout)
			defer cancel()
			r, err := u.clients[i].exchange(ctx, q)
			results <- result{r, err, i}
		}()
	}
	start()
	next := time.NewTicker(hurry)
	defer next.Stop()
	var refusal *mdns.Msg
	var errs []error
	for waiting > 0 {
		select {
		case x := <-results:
			waiting--
			if x.err == nil && x.r.Rcode != mdns.RcodeServerFailure && x.r.Rcode != mdns.RcodeRefused {
				u.mu.Lock()
				u.good = x.i
				u.mu.Unlock()
				return x.r, nil
			}
			if x.err != nil {
				errs = append(errs, x.err)
			} else {
				refusal = x.r
			}
			if started < len(u.clients) {
				start()
			}
		case <-next.C:
			if started < len(u.clients) {
				start()
			}
		}
	}
	if refusal != nil {
		return refusal, nil
	}
	return nil, errors.Join(errs...)
}
