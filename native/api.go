package native

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	mdns "github.com/miekg/dns"

	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// The application around the core asks it over HTTP on this machine. The paths are those of Clash, which web panels know;
// what they have no place for is under /uniconnect/, see docs/API.md. Every request needs the secret of the config.

type apiServer struct {
	c      *Core
	o      apiOptions
	server *http.Server
	up     websocket.Upgrader
}

func (c *Core) serveAPI(o *apiOptions) (*apiServer, error) {
	l, err := net.Listen("tcp", o.Listen)
	if err != nil {
		return nil, err
	}
	a := &apiServer{c: c, o: *o}
	a.up = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return a.sameSite(r) }}
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { say(w, map[string]string{"hello": "uniconnect-core"}) })
	m.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		say(w, map[string]any{"version": Version(), "core": CoreVersion, "profile": ProfileName, "environment": Environment(), "premium": true, "meta": true})
	})
	m.HandleFunc("GET /configs", a.configs)
	m.HandleFunc("PATCH /configs", a.setMode)
	m.HandleFunc("PUT /configs", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	m.HandleFunc("GET /proxies", a.proxies)
	m.HandleFunc("GET /proxies/{name}", a.proxy)
	m.HandleFunc("PUT /proxies/{name}", a.choose)
	m.HandleFunc("GET /proxies/{name}/delay", a.delay)
	m.HandleFunc("GET /group", a.groups)
	m.HandleFunc("GET /group/{name}/delay", a.groupDelay)
	m.HandleFunc("GET /rules", a.rules)
	m.HandleFunc("GET /connections", a.connections)
	m.HandleFunc("DELETE /connections", func(w http.ResponseWriter, _ *http.Request) {
		c.closeConns(func(*relayed) bool { return true })
		w.WriteHeader(http.StatusNoContent)
	})
	m.HandleFunc("DELETE /connections/{id}", func(w http.ResponseWriter, r *http.Request) {
		c.closeConns(func(x *relayed) bool { return x.id == r.PathValue("id") })
		w.WriteHeader(http.StatusNoContent)
	})
	m.HandleFunc("GET /traffic", a.traffic)
	m.HandleFunc("GET /memory", a.memory)
	m.HandleFunc("GET /logs", a.logs)
	m.HandleFunc("GET /dns/query", a.query)
	m.HandleFunc("GET /providers/proxies", func(w http.ResponseWriter, _ *http.Request) { say(w, map[string]any{"providers": struct{}{}}) })
	m.HandleFunc("GET /providers/rules", func(w http.ResponseWriter, _ *http.Request) { say(w, map[string]any{"providers": struct{}{}}) })
	m.HandleFunc("POST /cache/dns/flush", func(w http.ResponseWriter, _ *http.Request) {
		c.state.Load().resolver.Reset()
		w.WriteHeader(http.StatusNoContent)
	})

	m.HandleFunc("GET /uniconnect/state", a.state)
	m.HandleFunc("GET /uniconnect/measure", a.measure)
	m.HandleFunc("GET /uniconnect/explain", a.explain)
	m.HandleFunc("GET /uniconnect/adaptive", func(w http.ResponseWriter, _ *http.Request) { say(w, c.Adaptive()) })
	m.HandleFunc("POST /uniconnect/adaptive/{service}", a.adapt)
	m.HandleFunc("PATCH /uniconnect/adaptive/own/{id}", a.changeOwn)
	m.HandleFunc("DELETE /uniconnect/adaptive/own/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := c.DropAdaptive(r.PathValue("id")); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		say(w, c.Adaptive())
	})

	top := http.NewServeMux()
	if o.UI != "" {
		dir, err := filepath.Abs(o.UI)
		if err != nil {
			return nil, errors.Join(err, l.Close())
		}
		files := http.StripPrefix("/ui/", http.FileServer(http.Dir(dir))) // only pages: they ask for everything else with the secret
		top.Handle("GET /ui/", files)
		top.Handle("GET /ui", http.RedirectHandler("/ui/", http.StatusTemporaryRedirect))
	}
	top.Handle("/", a.guarded(m))
	a.server = &http.Server{Handler: a.local(top), ReadHeaderTimeout: 10 * time.Second, BaseContext: func(net.Listener) context.Context { return c.ctx }}
	go func() { _ = a.server.Serve(l) }()
	return a, nil
}

func (a *apiServer) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if a.server.Shutdown(ctx) != nil {
		_ = a.server.Close()
	}
}

// local: a page from the internet can make a browser ask this port under a name of its own (DNS rebinding). Whoever has a
// right to ask uses an address or "localhost".
func (a *apiServer) local(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil && !strings.EqualFold(host, "localhost") {
			fail(w, http.StatusForbidden, "only by an address")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *apiServer) sameSite(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return u.Host == r.Host || strings.EqualFold(u.Hostname(), "localhost") || err == nil && ip.IsLoopback()
}

func (a *apiServer) guarded(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.o.Secret != "" {
			given, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !bearer && websocket.IsWebSocketUpgrade(r) { // a browser cannot give a header there
				given = r.URL.Query().Get("token")
			}
			if subtle.ConstantTimeCompare([]byte(given), []byte(a.o.Secret)) != 1 {
				fail(w, http.StatusUnauthorized, "Unauthorized")
				return
			}
		}
		if r.Method != http.MethodGet && !a.sameSite(r) {
			fail(w, http.StatusForbidden, "from another site")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func say(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
}

func fail(w http.ResponseWriter, code int, text string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": text})
}

// ---------- mode ----------

func (a *apiServer) configs(w http.ResponseWriter, _ *http.Request) {
	s := a.c.state.Load()
	ports := map[string]int{}
	for _, p := range s.f.proxies {
		ports[p.Type] = int(p.ListenPort)
	}
	say(w, map[string]any{"mode": a.c.modeNow(), "mode-list": []string{"Rule", "Routes", "Global", "Direct"}, "log-level": s.f.Log.Level,
		"port": ports["http"], "socks-port": ports["socks"], "mixed-port": ports["mixed"], "allow-lan": false, "bind-address": "*",
		"tun": map[string]any{"enable": s.f.tun != nil}})
}

func (a *apiServer) setMode(w http.ResponseWriter, r *http.Request) {
	var v struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&v); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if v.Mode != "" { // connections that are open live on as they are, the new ones follow the new mode
		a.c.mode.Store(v.Mode)
		a.c.log.info("the mode is ", v.Mode)
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- servers and groups ----------

type pastDelay struct {
	Time  time.Time `json:"time"`
	Delay int64     `json:"delay"`
}

type proxyInfo struct {
	Type    string      `json:"type"`
	Name    string      `json:"name"`
	UDP     bool        `json:"udp"`
	History []pastDelay `json:"history"`
	Now     string      `json:"now,omitempty"`
	All     []string    `json:"all,omitempty"`
}

var kindNames = map[string]string{kindSelect: "Selector", kindFastest: "URLTest", kindBalance: "LoadBalance", kindTurns: "LoadBalance", route.Direct: "Direct",
	"balancer": "LoadBalance", "vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "shadowsocks": "Shadowsocks", "hysteria2": "Hysteria2", "hysteria": "Hysteria",
	"tuic": "TUIC", "wireguard": "WireGuard", "socks": "Socks5", "http": "Http", "anytls": "AnyTLS", "ssh": "SSH"}

func (a *apiServer) info(s *state, id string) (*proxyInfo, bool) {
	if id == "GLOBAL" { // panels want it: everything there is
		all := slices.Sorted(maps.Keys(s.nodes))
		return &proxyInfo{Type: "Fallback", Name: id, History: []pastDelay{}, All: all, Now: s.root()}, true
	}
	n := s.nodes[id]
	if n == nil {
		return nil, false
	}
	x := &proxyInfo{Name: id, UDP: true, History: a.c.delays.of(id)}
	kind := n.kind
	if n.group != nil {
		kind = n.group.kind
		x.Now = n.group.now().id
		for _, m := range n.group.members {
			x.All = append(x.All, m.id)
		}
	}
	if x.Type = kindNames[kind]; x.Type == "" {
		x.Type = kind
	}
	return x, true
}

// root is where everything without a rule goes.
func (s *state) root() string { return s.policy.roots()[0] }

func (a *apiServer) proxies(w http.ResponseWriter, _ *http.Request) {
	s := a.c.state.Load()
	out := map[string]*proxyInfo{}
	for _, id := range append(slices.Collect(maps.Keys(s.nodes)), "GLOBAL") {
		out[id], _ = a.info(s, id)
	}
	say(w, map[string]any{"proxies": out})
}

func (a *apiServer) groups(w http.ResponseWriter, _ *http.Request) {
	s := a.c.state.Load()
	out := []*proxyInfo{}
	for _, id := range slices.Sorted(maps.Keys(s.nodes)) {
		if s.nodes[id].group != nil {
			x, _ := a.info(s, id)
			out = append(out, x)
		}
	}
	say(w, map[string]any{"proxies": out})
}

func (a *apiServer) proxy(w http.ResponseWriter, r *http.Request) {
	if x, ok := a.info(a.c.state.Load(), r.PathValue("name")); ok {
		say(w, x)
		return
	}
	fail(w, http.StatusNotFound, "Resource not found")
}

// Choose takes another server of a group. Connections go on through the one before unless the group says otherwise.
func (c *Core) Choose(group, member string) error {
	s := c.state.Load()
	g, m := s.nodes[group], s.nodes[member]
	switch {
	case g == nil || g.group == nil || g.group.kind != kindSelect:
		return errors.New("there is no such group to choose in")
	case m == nil && s.f.left[member] != nil:
		return s.f.left[member]
	case m == nil || !slices.Contains(g.group.members, m):
		return errors.New("the server is not in the group")
	}
	if g.group.current() == m {
		return nil
	}
	through := g.group.current()
	g.group.choose(m)
	s.touch()
	c.log.info("group ", group, ": ", member, " is chosen")
	if g.group.interrupt {
		c.closeConns(func(r *relayed) bool {
			return slices.Contains(r.chain, group) && !m.carries(r.leaf) && through.carries(r.leaf)
		})
	}
	return nil
}

func (a *apiServer) choose(w http.ResponseWriter, r *http.Request) {
	var v struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&v); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.c.Choose(r.PathValue("name"), v.Name); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func timeoutOf(r *http.Request, usual time.Duration) time.Duration {
	if ms, err := strconv.Atoi(r.URL.Query().Get("timeout")); err == nil && ms > 0 {
		return min(time.Duration(ms)*time.Millisecond, time.Minute)
	}
	return usual
}

// linkOf is what to open; the answer to a link without encryption comes from the site itself, as it is asked for.
func linkOf(r *http.Request) (string, error) {
	s := r.URL.Query().Get("url")
	if s == "" {
		return defaultProbe, nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("the url begins with http:// or https://")
	}
	return s, nil
}

func (a *apiServer) delay(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("name")
	n := a.c.state.Load().nodes[id]
	if n == nil {
		fail(w, http.StatusNotFound, "Resource not found")
		return
	}
	to, err := linkOf(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeoutOf(r, probeTimeout))
	defer cancel()
	d, err := measure(ctx, n, to)
	a.c.delays.add(id, d)
	switch {
	case ctx.Err() != nil:
		fail(w, http.StatusGatewayTimeout, "Timeout")
	case err != nil:
		fail(w, http.StatusServiceUnavailable, err.Error())
	default:
		say(w, map[string]int64{"delay": max(d.Milliseconds(), 1)})
	}
}

func (a *apiServer) groupDelay(w http.ResponseWriter, r *http.Request) {
	n := a.c.state.Load().nodes[r.PathValue("name")]
	to, err := linkOf(r)
	switch {
	case n == nil || n.group == nil:
		fail(w, http.StatusNotFound, "Resource not found")
		return
	case err != nil:
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	type one struct {
		id string
		d  time.Duration
	}
	results := make(chan one, len(n.group.members))
	room := make(chan struct{}, 8)
	for _, m := range n.group.members {
		go func() {
			room <- struct{}{}
			defer func() { <-room }()
			ctx, cancel := context.WithTimeout(r.Context(), timeoutOf(r, probeTimeout))
			defer cancel()
			d, _ := measure(ctx, m, to)
			results <- one{m.id, d}
		}()
	}
	out := map[string]int64{}
	for range n.group.members {
		x := <-results
		a.c.delays.add(x.id, x.d)
		if x.d > 0 {
			out[x.id] = max(x.d.Milliseconds(), 1)
		}
	}
	say(w, out)
}

// ---------- rules ----------

func (a *apiServer) rules(w http.ResponseWriter, _ *http.Request) {
	type rule struct {
		Type    string `json:"type"`
		Payload string `json:"payload"`
		Proxy   string `json:"proxy"`
	}
	out := []rule{}
	switch p := a.c.state.Load().policy.(type) {
	case *orderedPolicy:
		for i := range p.rules {
			r := &p.rules[i]
			to := r.to
			if r.action != "route" {
				to = r.action
			}
			out = append(out, rule{"rule", r.title, to})
		}
		out = append(out, rule{"final", "", p.final})
	case *tablePolicy:
		for i, r := range p.f.Rules {
			name := r.Name
			if name == "" {
				name = "rule " + itoa(i+1)
			}
			out = append(out, rule{"rule", name, r.Route})
		}
		for _, s := range p.f.Services {
			if s.Route != "" {
				out = append(out, rule{"service", s.ID, s.Route})
			}
		}
		out = append(out, rule{"default", "", p.f.Default})
	}
	say(w, map[string]any{"rules": out})
}

// ---------- connections and traffic ----------

type connInfo struct {
	ID       string            `json:"id"`
	Metadata map[string]string `json:"metadata"`
	Upload   int64             `json:"upload"`
	Download int64             `json:"download"`
	Start    time.Time         `json:"start"`
	Chains   []string          `json:"chains"`
	Rule     string            `json:"rule"`
	Payload  string            `json:"rulePayload"`
	Place    string            `json:"place"` // vpn, direct, local
}

type totals struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type snapshot struct {
	Download    int64             `json:"downloadTotal"`
	Upload      int64             `json:"uploadTotal"`
	Places      map[string]totals `json:"places"`
	Connections []connInfo        `json:"connections"`
	Memory      uint64            `json:"memory"`
}

func (c *Core) places() (out map[string]totals, up, down int64) {
	out = map[string]totals{}
	for i := range c.total {
		t := totals{c.total[i].up.Load(), c.total[i].down.Load()}
		out[placeNames[i]] = t
		up, down = up+t.Up, down+t.Down
	}
	return
}

func heapNow() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapInuse + m.StackInuse
}

func (c *Core) snapshot() snapshot {
	s := snapshot{Connections: []connInfo{}, Memory: heapNow()}
	s.Places, s.Upload, s.Download = c.places()
	list := c.open()
	slices.SortFunc(list, func(a, b *relayed) int { return b.start.Compare(a.start) })
	for _, r := range list {
		m := map[string]string{"network": r.conn.Network, "type": r.kind + "/" + r.conn.Inbound, "host": r.conn.Domain, "dnsMode": "normal", "processPath": r.conn.Path,
			"destinationPort": itoa(int(r.conn.Port)), "sniffed": r.conn.Protocol}
		if r.from.IsValid() {
			m["sourceIP"], m["sourcePort"] = r.from.Addr().String(), itoa(int(r.from.Port()))
		}
		if r.conn.IP.IsValid() {
			m["destinationIP"] = r.conn.IP.String()
		}
		if r.pid != 0 {
			m["processID"] = strconv.FormatUint(uint64(r.pid), 10)
		}
		rule := r.why.Level
		if r.why.Rule != "" {
			rule = r.why.Rule
		}
		s.Connections = append(s.Connections, connInfo{ID: r.id, Metadata: m, Upload: r.size.up.Load(), Download: r.size.down.Load(), Start: r.start, Chains: r.chain,
			Rule: rule, Payload: r.why.By, Place: placeNames[r.place]})
	}
	return s
}

// stream sends a value again and again: over a WebSocket, or line by line.
func (a *apiServer) stream(w http.ResponseWriter, r *http.Request, every time.Duration, next func() any) {
	send := func(v any) error {
		if err := json.NewEncoder(w).Encode(v); err != nil {
			return err
		}
		return http.NewResponseController(w).Flush()
	}
	gone := r.Context().Done()
	if websocket.IsWebSocketUpgrade(r) {
		conn, err := a.up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		ended := make(chan struct{})
		gone = ended
		go func() { // whoever listens says nothing; this notices the end
			defer close(ended)
			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					return
				}
			}
		}()
		stop := context.AfterFunc(a.c.ctx, func() { _ = conn.Close() })
		defer stop()
		send = func(v any) error {
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			return conn.WriteJSON(v)
		}
	} else {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if send(next()) != nil {
			return
		}
		select {
		case <-gone:
			return
		case <-a.c.ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *apiServer) connections(w http.ResponseWriter, r *http.Request) {
	if !websocket.IsWebSocketUpgrade(r) {
		say(w, a.c.snapshot())
		return
	}
	every := time.Second
	if ms, err := strconv.Atoi(r.URL.Query().Get("interval")); err == nil && ms >= 100 {
		every = time.Duration(ms) * time.Millisecond
	}
	a.stream(w, r, every, func() any { return a.c.snapshot() })
}

func (a *apiServer) traffic(w http.ResponseWriter, r *http.Request) {
	_, up, down := a.c.places()
	a.stream(w, r, time.Second, func() any {
		_, u, d := a.c.places()
		out := totals{u - up, d - down}
		up, down = u, d
		return out
	})
}

func (a *apiServer) memory(w http.ResponseWriter, r *http.Request) {
	a.stream(w, r, time.Second, func() any { return map[string]uint64{"inuse": heapNow(), "oslimit": 0} })
}

func (a *apiServer) logs(w http.ResponseWriter, r *http.Request) {
	level, ok := logLevels[r.URL.Query().Get("level")]
	if !ok {
		fail(w, http.StatusBadRequest, "unknown level")
		return
	}
	lines, stop := a.c.log.listen(level)
	defer stop()
	send := func(v any) error {
		if err := json.NewEncoder(w).Encode(v); err != nil {
			return err
		}
		return http.NewResponseController(w).Flush()
	}
	if websocket.IsWebSocketUpgrade(r) {
		conn, err := a.up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		go func() {
			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					stop()
					return
				}
			}
		}()
		send = conn.WriteJSON
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-a.c.ctx.Done():
			return
		case l, ok := <-lines:
			if !ok || send(l) != nil {
				return
			}
		}
	}
}

// ---------- DNS ----------

func (a *apiServer) query(w http.ResponseWriter, r *http.Request) {
	name, kind := r.URL.Query().Get("name"), strings.ToUpper(r.URL.Query().Get("type"))
	if kind == "" {
		kind = "A"
	}
	typ, ok := mdns.StringToType[kind]
	if name == "" || !ok {
		fail(w, http.StatusBadRequest, "a name and a type are needed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), questionTimeout)
	defer cancel()
	m, err := a.c.query(ctx, name, typ)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	type record struct {
		Name string `json:"name"`
		Type uint16 `json:"type"`
		TTL  uint32 `json:"TTL"`
		Data string `json:"data"`
	}
	records := func(list []mdns.RR) (out []record) {
		for _, x := range list {
			h := x.Header()
			out = append(out, record{h.Name, h.Rrtype, h.Ttl, strings.TrimPrefix(x.String(), h.String())})
		}
		return
	}
	out := map[string]any{"Status": m.Rcode, "Question": m.Question, "TC": m.Truncated, "RD": m.RecursionDesired, "RA": m.RecursionAvailable, "AD": m.AuthenticatedData, "CD": m.CheckingDisabled}
	for name, list := range map[string][]mdns.RR{"Answer": m.Answer, "Authority": m.Ns, "Additional": m.Extra} {
		if len(list) > 0 {
			out[name] = records(list)
		}
	}
	say(w, out)
}

// ---------- what Clash has no place for ----------

// State is what the core is doing, for the application around it.
type State struct {
	Version     string            `json:"version"`
	Profile     string            `json:"profile"`
	Mode        string            `json:"mode"`
	Tunnel      string            `json:"tunnel,omitempty"` // the name of the interface
	Network     string            `json:"network"`
	Servers     []ServerEngine    `json:"servers"`
	Warnings    []string          `json:"warnings"`
	Places      map[string]totals `json:"places"`
	Connections int               `json:"connections"`
}

func (c *Core) Status() State {
	s := c.state.Load()
	x := State{Version: CoreVersion, Profile: ProfileName, Mode: c.modeNow(), Network: c.out.network(), Servers: c.Engines(), Warnings: s.f.warnings, Connections: len(c.open())}
	if x.Warnings == nil {
		x.Warnings = []string{}
	}
	x.Places, _, _ = c.places()
	if s.f.tun != nil {
		x.Tunnel = s.f.tun.InterfaceName
	}
	return x
}

func (a *apiServer) state(w http.ResponseWriter, _ *http.Request) { say(w, a.c.Status()) }

func (a *apiServer) measure(w http.ResponseWriter, r *http.Request) {
	to, err := linkOf(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	count, _ := strconv.Atoi(r.URL.Query().Get("count"))
	m, err := a.c.Measure(r.Context(), r.URL.Query().Get("way"), to, count, timeoutOf(r, probeTimeout))
	switch {
	case errors.Is(err, errNoWay):
		fail(w, http.StatusNotFound, err.Error())
	case err != nil:
		fail(w, http.StatusServiceUnavailable, err.Error())
	default:
		say(w, m)
	}
}

func (a *apiServer) explain(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	x := route.Conn{Network: "tcp", Domain: q.Get("domain"), Path: q.Get("app"), Protocol: q.Get("protocol"), Inbound: q.Get("inbound"), Port: 443}
	if s := q.Get("network"); s != "" {
		x.Network = s
	}
	if s := q.Get("port"); s != "" {
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil {
			fail(w, http.StatusBadRequest, "bad port")
			return
		}
		x.Port = uint16(n)
	}
	if s := q.Get("ip"); s != "" {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			fail(w, http.StatusBadRequest, "bad address")
			return
		}
		x.IP = ip.Unmap()
	}
	if s := q.Get("source"); s != "" {
		from, err := netip.ParseAddr(s)
		if err != nil {
			fail(w, http.StatusBadRequest, "bad source")
			return
		}
		x.Source = from.Unmap()
	}
	out, err := a.c.Explain(x)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	say(w, out)
}

func (a *apiServer) adapt(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	if err := a.c.Adapt(ctx, r.PathValue("service")); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	say(w, a.c.Adaptive())
}

func (a *apiServer) changeOwn(w http.ResponseWriter, r *http.Request) {
	var v struct {
		Tag *string `json:"tag"`
		Off *bool   `json:"off"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&v); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.c.ChangeAdaptive(r.PathValue("id"), v.Tag, v.Off); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	say(w, a.c.Adaptive())
}
