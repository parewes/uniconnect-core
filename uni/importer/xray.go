package importer

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni/config"
	"github.com/parewes/uniconnect-core/v2/uni/group"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
)

// Xray reads the servers of a config of Xray: {"outbounds": […], "routing": {"balancers": […]}, …}. id names the result:
// the first server, or the balancer if there is one.
func Xray(raw []byte, id string) (*Result, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	r := &Result{}
	n := newNode(m, id, r)
	if b := n.sub("routing").objects("balancers"); len(b) > 0 && m["balancer"] == nil {
		m["balancer"] = b[0].m
		if len(b) > 1 {
			r.warn("%s: only the first of %d balancers is used", id, len(b))
		}
	}
	for _, k := range []string{"log", "inbounds", "dns", "policy", "stats", "api", "routing", "remarks", "meta"} { // not about servers
		delete(m, k)
	}
	r.xrayGroup(newNode(m, id, r))
	return r, nil
}

// xrayGroup reads {"outbounds": […], "balancer": {…}, "observatory": {…}}: what the outbound type "xray" has.
func (r *Result) xrayGroup(n *node) {
	defer n.own()
	n.skip("type", "tag", "log_level", "unblock", "detour")
	balancer := n.sub("balancer")
	list := n.objects("outbounds")
	id := func(tag string) string { return n.path + "/" + tag }
	main := "" // without a balancer the first server has the name of the whole
	ids := map[string]string{}
	plainly := map[string]bool{} // outbounds that send everything directly and change nothing
	var tags []string
	for i, o := range list {
		tag := first(o.text("tag"), fmt.Sprintf("node%d", i))
		ids[tag] = id(tag)
		if balancer == nil && main == "" && !service(o.text("protocol")) {
			main, ids[tag] = tag, n.path
		}
		tags = append(tags, tag)
	}
	known := map[string]bool{}
	for i, o := range list {
		if p := o.text("protocol"); service(p) {
			if via := o.sub("streamSettings").sub("sockopt"); via != nil || o.sub("settings").find("fragment", "noises") != nil {
				r.warn("%s: %s with fragmentation or noise is not in the new engine yet", n.path, tags[i])
			} else if p = strings.ToLower(p); p == "freedom" || p == "direct" {
				plainly[tags[i]] = true
			}
		}
	}
	for i, o := range list {
		if service(o.text("protocol")) {
			continue
		}
		s, via, err := xray(o)
		if via != "" && !plainly[via] {
			if s.Via = ids[via]; s.Via == "" {
				err = errors.Join(err, fmt.Errorf("it goes through %q, which is not here", via))
			}
		}
		o.path = ids[tags[i]]
		before := len(r.Servers)
		r.add(o, s, err)
		known[tags[i]] = len(r.Servers) > before
	}
	if balancer != nil {
		r.balancer(n, balancer, tags, ids, known)
	}
}

func (r *Result) balancer(n, balancer *node, tags []string, ids map[string]string, known map[string]bool) {
	matches := func(prefixes []string, tag string) bool {
		return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(tag, p) })
	}
	g := config.Group{ID: n.path, Type: "random"}
	balancer.skip("tag")
	strategy := balancer.sub("strategy")
	kind := strings.ToLower(strategy.text("type"))
	switch kind {
	case "leastping":
		g.Type = "urltest"
	case "leastload":
		g.Type = "least-load"
	case "roundrobin":
		g.Type = "round-robin"
	case "", "random":
	default:
		r.warn("%s: the strategy %s is not in the new engine", n.path, kind)
	}
	selector := balancer.list("selector")
	for _, tag := range tags {
		if matches(selector, tag) && known[tag] {
			g.Members = append(g.Members, ids[tag])
		}
	}
	if f := balancer.text("fallbackTag"); known[f] {
		g.Default = ids[f]
	} else if f != "" {
		r.warn("%s: the fallback %q is not a server", n.path, f)
	}
	// how to measure
	watched := func(o *node) {
		if s := o.list("subjectSelector"); slices.ContainsFunc(tags, func(tag string) bool { return matches(selector, tag) && known[tag] && !matches(s, tag) }) {
			r.warn("%s: not all servers of the balancer are measured", n.path)
		}
	}
	if o := n.sub("observatory"); o != nil {
		watched(o)
		g.URL, g.Interval = o.text("probeUrl", "probeURL"), o.text("probeInterval")
		g.Probe = &group.Probe{URL: g.URL, Interval: span(g.Interval), Together: o.yes("enableConcurrency")}
	}
	if o := n.sub("burstObservatory"); o != nil {
		watched(o)
		p := o.sub("pingConfig")
		g.URL, g.Interval = p.text("destination"), p.text("interval")
		g.Probe = &group.Probe{URL: g.URL, Interval: span(g.Interval), Timeout: span(p.text("timeout")), Samples: p.whole("sampling"), Method: strings.ToUpper(p.text("httpMethod")),
			Connectivity: p.text("connectivity")}
		if g.Probe.Samples <= 0 {
			g.Probe.Samples = 10
		}
	}
	if o := strategy.sub("settings"); o != nil && g.Type == "least-load" {
		g.Load = group.Load{Expected: max(0, o.whole("expected")), MaxRTT: span(o.text("maxRTT"))}
		g.Load.Tolerance, _ = strconv.ParseFloat(o.text("tolerance"), 64)
		g.Load.Tolerance = min(max(g.Load.Tolerance, 0), 1)
		for _, b := range o.list("baselines") {
			g.Load.Baselines = append(g.Load.Baselines, span(b))
		}
		slices.Sort(g.Load.Baselines)
	}
	balancer.unread()
	if len(g.Members) == 0 {
		r.warn("%s: no servers are left in the group", n.path)
		return
	}
	r.Groups = append(r.Groups, g)
}

// span is a duration of Xray: "1m30s", or a number of nanoseconds.
func span(s string) time.Duration {
	if d, err := time.ParseDuration(s); err == nil {
		return d
	}
	n, _ := strconv.ParseInt(s, 10, 64)
	return time.Duration(n)
}

// service outbounds are not servers.
func service(protocol string) bool {
	switch strings.ToLower(protocol) {
	case "freedom", "direct", "blackhole", "block", "dns", "loopback":
		return true
	}
	return false
}

// xray reads one outbound; via is the tag of the one it goes through.
func xray(n *node) (s config.Server, via string, err error) {
	n.skip("tag")
	if mux := n.sub("mux"); mux != nil { // Xray itself ignores it now
		mux.skip("enabled", "concurrency", "xudpConcurrency", "xudpProxyUDP443")
	}
	st := n.sub("settings")
	// the nested form of older versions
	server, user := st, st
	if l := st.objects("vnext", "servers"); len(l) > 0 {
		server, user = l[0], l[0]
		if u := l[0].objects("users"); len(u) > 0 {
			user = u[0]
		}
	}
	s = config.Server{Address: server.text("address"), Port: server.port("port")}
	user.skip("level", "email", "alterId", "seed", "testpre", "testseed")
	server.skip("level", "email")
	if m := first2(st.sub("multiplex"), user.sub("multiplex")); m != nil {
		x := &config.Multiplex{Protocol: config.Cool, Concurrency: m.whole("concurrency"), UDPConcurrency: m.whole("xudpConcurrency"), UDP443: m.text("xudpProxyUDP443")}
		if strings.EqualFold(n.text("protocol"), "vless") && (x.Concurrency != 0 || x.UDPConcurrency != 0) { // the others do not look at it
			s.Multiplex = x
		}
	}
	switch p := strings.ToLower(n.text("protocol")); p {
	case "vless":
		s.Protocol, s.UUID, s.Flow, s.Encryption = config.VLESS, user.text("id"), user.text("flow"), user.text("encryption")
	case "vmess":
		s.Protocol, s.UUID, s.Security = config.VMess, user.text("id"), user.text("security")
	case "trojan":
		s.Protocol, s.Password = config.Trojan, user.text("password")
	case "shadowsocks":
		s.Protocol, s.Method, s.Password = config.Shadowsocks, user.text("method"), user.text("password")
		user.skip("uot", "UoTVersion")
	case "socks", "http":
		s.Protocol, s.Username, s.Password = p, user.text("user"), user.text("pass")
	case "wireguard":
		s.Protocol = config.WireGuardP
		w := &config.WireGuard{PrivateKey: st.text("secretKey"), Addresses: st.list("address"), MTU: st.whole("mtu")}
		common := reserved(st.find("reserved"))
		st.skip("workers", "noKernelTun", "domainStrategy")
		for _, p := range st.objects("peers") {
			host, port := split(p.text("endpoint"))
			w.Peers = append(w.Peers, config.Peer{Address: host, Port: port, PublicKey: p.text("publicKey"), PreSharedKey: p.text("preSharedKey"),
				AllowedIPs: p.list("allowedIPs"), Keepalive: p.whole("keepAlive"), Reserved: common})
		}
		s.WireGuard, s.Address, s.Port = w, "", 0
	default:
		return s, "", fmt.Errorf("%s: %w", p, errUnsupported)
	}
	if err != nil {
		return
	}
	stream := n.sub("streamSettings")
	if ps := n.sub("proxySettings"); ps != nil {
		via = ps.text("tag")
		ps.skip("transportLayer")
	}
	if o := stream.sub("sockopt"); o != nil {
		via = first(o.text("dialerProxy"), via)
		o.skip("mark", "tcpFastOpen", "tcpMptcp", "tcpKeepAliveInterval", "tcpKeepAliveIdle", "domainStrategy", "tproxy", "happyEyeballs")
	}
	s.TLS, s.Transport, err = xrayStream(stream)
	if s.Transport != nil && s.Protocol == config.WireGuardP {
		s.Transport = nil
	}
	return
}

func first2(a, b *node) *node {
	if a != nil {
		return a
	}
	return b
}

// lists reads headers whose values may be lists.
func lists(n *node) map[string][]string {
	if n == nil {
		return nil
	}
	out := map[string][]string{}
	for k, v := range n.m {
		n.skip(k)
		switch x := v.(type) {
		case string:
			out[k] = []string{x}
		case []any:
			for _, s := range x {
				out[k] = append(out[k], plain(s))
			}
		}
	}
	return out
}

func xrayStream(n *node) (t *config.TLS, tr *config.Transport, err error) {
	if n == nil {
		return
	}
	switch s := strings.ToLower(n.text("security")); s {
	case "", "none":
	case "tls":
		t = &config.TLS{}
		if c := n.sub("tlsSettings"); c != nil {
			t.ServerName, t.ALPN, t.Fingerprint, t.Insecure = c.text("serverName"), c.list("alpn"), c.text("fingerprint"), c.yes("allowInsecure")
			if t.Fingerprint == "unsafe" { // that is how Xray calls Go's own TLS
				t.Fingerprint = ""
			}
			if t.Pins, err = pins(c.list("pinnedPeerCertSha256", "pinnedPeerCertificateSha256")); err != nil {
				return
			}
			c.skip("enableSessionResumption", "show")
			if t.ECH, err = echOf(c.text("echConfigList")); err != nil {
				return nil, nil, err
			}
		}
	case "reality":
		c := n.sub("realitySettings")
		t = &config.TLS{ServerName: c.text("serverName"), Fingerprint: first(c.text("fingerprint"), "chrome"),
			Reality: &config.Reality{Key: c.text("publicKey", "password"), ShortID: c.text("shortId"), SpiderX: c.text("spiderX"), MLDSA65: c.text("mldsa65Verify")}}
		c.skip("show")
	default:
		return nil, nil, fmt.Errorf("unknown security %q", s)
	}
	network := strings.ToLower(first(n.text("network"), "tcp"))
	mask := n.sub("finalmask")
	if mask != nil && network != "kcp" && network != "mkcp" {
		return nil, nil, errors.New("finalmask is not in the new engine yet")
	}
	tr = &config.Transport{}
	switch network {
	case "kcp", "mkcp":
		c := n.sub("kcpSettings")
		tr.Type = "mkcp"
		tr.KCP = &stream.KCP{MTU: c.whole("mtu"), TTI: c.whole("tti"), Up: c.whole("uplinkCapacity"), Down: c.whole("downlinkCapacity"),
			Times: c.whole("cwndMultiplier"), Buffer: c.whole("maxSendingWindow")}
		c.skip("congestion", "readBufferSize", "writeBufferSize")
		h := c.sub("header")
		if s := h.text("type"); mask == nil && (c.text("seed") != "" || s != "" && s != "none") { // Xray itself ignores them now
			return nil, nil, errors.New("mKCP with a header or a seed in kcpSettings, and not in finalmask, stays as it is")
		}
		h.skip("type", "domain")
		c.skip("seed")
		tr.KCP.Masks, err = kcpMasks(mask)
	case "tcp", "raw":
		h := n.sub("tcpSettings", "rawSettings").sub("header")
		switch kind := strings.ToLower(h.text("type")); kind {
		case "", "none":
			tr = nil
		case "http":
			q := h.sub("request")
			tr.Type, tr.Header = "http-header", &stream.HTTPHeader{Method: q.text("method"), Version: q.text("version"), Paths: q.list("path"), Headers: lists(q.sub("headers"))}
			h.skip("response") // the server knows what it answers
		default:
			return nil, nil, fmt.Errorf("the header %s of TCP is not in the new engine", kind)
		}
	case "ws", "websocket":
		c := n.sub("wsSettings")
		tr.Type, tr.Path = "ws", c.text("path")
		host, headers := c.headers("headers")
		tr.Host, tr.Headers = first(c.text("host"), host), headers
		tr.EarlyData, tr.EarlyDataHeader = c.whole("maxEarlyData"), c.text("earlyDataHeaderName")
		c.skip("acceptProxyProtocol", "heartbeatPeriod")
	case "httpupgrade":
		c := n.sub("httpupgradeSettings")
		tr.Type, tr.Path = "httpupgrade", c.text("path")
		host, headers := c.headers("headers")
		tr.Host, tr.Headers = first(c.text("host"), host), headers
		c.skip("acceptProxyProtocol")
	case "grpc", "gun":
		c := n.sub("grpcSettings", "gunSettings")
		tr.Type, tr.ServiceName, tr.MultiMode, tr.Host = "grpc", c.text("serviceName"), c.yes("multiMode"), c.text("authority")
		c.skip("idle_timeout", "health_check_timeout", "permit_without_stream", "initial_windows_size", "user_agent")
	case "h2", "http":
		c := n.sub("httpSettings")
		tr.Type, tr.Path = "http", c.text("path")
		if l := c.list("host"); len(l) > 0 {
			tr.Host = l[0]
		}
		c.skip("read_idle_timeout", "health_check_timeout")
	case "xhttp", "splithttp":
		err = xhttp(n.sub("xhttpSettings", "splithttpSettings"), tr)
	default:
		return nil, nil, fmt.Errorf("the transport %s is not in the new engine yet", network)
	}
	return
}

// kcpMasks reads finalmask: the first mask is next to the data.
func kcpMasks(n *node) (out []stream.KCPMask, err error) {
	if n == nil {
		return
	}
	for _, m := range n.objects("udp") {
		if t := m.text("type"); t != "mkcp-legacy" {
			return nil, fmt.Errorf("the mask %s is not in the new engine yet", t)
		}
		s := m.sub("settings")
		out = append(out, stream.KCPMask{Header: s.text("header"), Value: s.text("value")})
	}
	if len(n.objects("tcp")) > 0 || n.find("quicParams") != nil {
		return nil, errors.New("finalmask for something else than mKCP is not in the new engine yet")
	}
	return
}

// echOf reads what Xray has for ECH: the keys in base64, or where to ask for them, "https://1.1.1.1/dns-query" or
// "name.example+udp://1.1.1.1".
func echOf(s string) (*config.ECH, error) {
	if s == "" {
		return nil, nil
	}
	if !strings.Contains(s, "://") {
		return &config.ECH{Config: s}, nil
	}
	name, server, ok := strings.Cut(s, "+")
	if !ok {
		name, server = "", s
	}
	if strings.HasPrefix(server, "h2c://") {
		return nil, errors.New("ECH with DNS over h2c is not in the new engine yet")
	}
	return &config.ECH{Name: name, DNS: server}, nil
}

func xhttp(c *node, tr *config.Transport) error {
	tr.Type = "xhttp"
	if c == nil {
		return nil
	}
	tr.Path, tr.Host = c.text("path"), c.text("host")
	mode := c.text("mode")
	if e := c.sub("extra"); e != nil { // "extra" has everything but these three
		e.skip("path", "host", "mode")
		c = e
	}
	_, tr.Headers = c.headers("headers")
	raw, err := json.Marshal(c.m)
	if err != nil {
		return err
	}
	tr.XHTTP = &stream.XHTTP{}
	if err := json.Unmarshal(raw, tr.XHTTP); err != nil {
		return fmt.Errorf("xhttp: %w", err)
	}
	tr.XHTTP.Mode = mode
	c.skip("xPaddingBytes", "xPaddingObfsMode", "xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod", "uplinkHTTPMethod",
		"sessionIDPlacement", "sessionIDKey", "sessionIDTable", "sessionIDLength", "seqPlacement", "seqKey", "uplinkDataPlacement", "uplinkDataKey",
		"uplinkChunkSize", "noGRPCHeader", "scMaxEachPostBytes", "scMinPostsIntervalMs", "xmux",
		"noSSEHeader", "scMaxBufferedPosts", "scStreamUpServerSecs", "serverMaxHeaderBytes") // the last four are for servers
	if d := c.sub("downloadSettings"); d != nil {
		down := &config.Download{Address: d.text("address"), Port: d.port("port")}
		if down.TLS, down.Transport, err = xrayStream(d); err != nil {
			return fmt.Errorf("downloadSettings: %w", err)
		}
		if down.Transport == nil {
			return errors.New("downloadSettings: the transport must be xhttp")
		}
		if o := d.sub("sockopt"); o != nil {
			o.skip("penetrate")
		}
		tr.Download = down
	}
	return nil
}

// pins: hex, with or without colons, or base64.
func pins(list []string) ([]string, error) {
	var out []string
	for _, item := range list {
		for _, p := range strings.Split(item, "~") {
			b, err := hex.DecodeString(strings.ReplaceAll(p, ":", ""))
			if err != nil {
				b, err = config.Base64(p)
			}
			if err != nil || len(b) != 32 {
				return nil, fmt.Errorf("bad certificate hash %q", p)
			}
			out = append(out, hex.EncodeToString(b))
		}
	}
	return out, nil
}
