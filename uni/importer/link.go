package importer

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/parewes/uniconnect-core/v2/uni/browser"
	"github.com/parewes/uniconnect-core/v2/uni/config"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
)

// Links reads share links, one per line. The names after # become names, the ids are numbers.
func Links(text string) *Result {
	r := &Result{}
	for _, line := range strings.Split(text, "\n") { // not by spaces: names have them
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id := strconv.Itoa(len(r.Servers) + 1)
		s, err := r.link(line, id)
		if err != nil {
			scheme, _, _ := strings.Cut(line, "://")
			r.warn("link %s (%s): %v", id, scheme, err) // not the link itself: it has the password
			continue
		}
		s.ID = id
		r.Servers = append(r.Servers, s)
	}
	return r
}

func (r *Result) link(raw, id string) (s config.Server, err error) {
	scheme, body, ok := strings.Cut(raw, "://")
	if !ok {
		return s, errors.New("not a link")
	}
	scheme = strings.ToLower(scheme)
	switch scheme {
	case "vmess":
		if b, e := config.Base64(strings.SplitN(body, "#", 2)[0]); e == nil && json.Valid(b) {
			return r.vmessJSON(b, id)
		}
	case "ss":
		if raw, err = plainSS(raw); err != nil {
			return
		}
	case "hysteria2", "hy2":
		raw = firstPort(raw)
	case "ssr":
		return linkSSR(body)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return s, errors.New("bad link") // the error of url has the link in it
	}
	q := u.Query()
	port, _ := strconv.ParseUint(u.Port(), 10, 16)
	user := u.User.Username()
	password, _ := u.User.Password()
	s = config.Server{Name: u.Fragment, Address: u.Hostname(), Port: uint16(port)}
	switch scheme {
	case "vless", "trojan", "vmess", "anytls":
		s.Protocol = scheme
		switch scheme {
		case "vless":
			s.UUID, s.Flow, s.Encryption = user, q.Get("flow"), q.Get("encryption")
		case "vmess":
			s.UUID, s.Security = user, q.Get("encryption")
		default:
			s.Password = user
			if password != "" {
				s.Password += ":" + password
			}
		}
		err = linkStream(&s, q, scheme == "trojan" || scheme == "anytls")
	case "ss":
		s.Protocol, s.Method, s.Password = config.Shadowsocks, user, password
		if p := q.Get("plugin"); p != "" {
			name, options, _ := strings.Cut(p, ";")
			o := newNode(sip003(name, options), "plugin "+id, r)
			if err = plugin(name, o, "", &s); err != nil {
				return
			}
			o.unread()
		}
	case "socks", "socks5":
		s.Protocol, s.Username, s.Password = config.SOCKS, user, password
		if password == "" && user != "" { // base64 of user:password
			if b, e := config.Base64(user); e == nil {
				if a, p, ok := strings.Cut(string(b), ":"); ok {
					s.Username, s.Password = a, p
				}
			}
		}
	case "hysteria2", "hy2":
		s.Protocol = config.Hysteria
		s.Password = user
		if password != "" {
			s.Password += ":" + password
		}
		s.TLS = linkTLS(q)
		if s.TLS.Pins, err = pins(nonEmpty(q.Get("pinSHA256"))); err != nil {
			return
		}
		h := &config.Hysteria2{Obfs: q.Get("obfs"), ObfsPassword: q.Get("obfs-password"), Ports: nonEmpty(q.Get("mport")), HopMin: seconds(q.Get("hop-interval"))}
		if h.Obfs == "none" {
			h.Obfs = ""
		}
		h.Up, h.Down = rate(first(q.Get("upmbps"), "0")), rate(first(q.Get("downmbps"), "0"))
		s.Hysteria2 = h
		if s.Port == 0 {
			s.Port = 443
		}
	case "tuic":
		s.Protocol, s.UUID, s.Password = config.Tuic, user, password
		s.TLS = linkTLS(q)
		s.TUIC = &config.TUIC{Congestion: first(q.Get("congestion_control"), q.Get("congestion-controller")), UDPStreams: q.Get("udp_relay_mode") == "quic",
			EarlyData: q.Get("reduce_rtt") == "1"}
	case "wireguard", "wg":
		s.Protocol = config.WireGuardP
		w := &config.WireGuard{PrivateKey: user, Addresses: list(first(q.Get("address"), q.Get("ip"))), Peers: []config.Peer{{Address: s.Address, Port: s.Port,
			PublicKey: first(q.Get("publickey"), q.Get("publicKey"), q.Get("public_key")), PreSharedKey: first(q.Get("presharedkey"), q.Get("preSharedKey")),
			AllowedIPs: list(q.Get("allowedips")), Reserved: reserved(q.Get("reserved"))}}}
		w.MTU, _ = strconv.Atoi(q.Get("mtu"))
		w.Peers[0].Keepalive, _ = strconv.Atoi(q.Get("keepalive"))
		s.WireGuard, s.Address, s.Port = w, "", 0
		return s, nil
	default:
		var known bool
		if known, err = linkThird(scheme, u, q, &s); !known {
			return s, fmt.Errorf("%s: %w", scheme, errUnsupported)
		}
	}
	if err == nil && (s.Address == "" || s.Port == 0 && (s.Mieru == nil || s.Mieru.Ports == "")) {
		err = errors.New("no address or port")
	}
	return
}

func list(s string) []string {
	return (&node{m: map[string]any{"x": s}, used: map[string]bool{}}).list("x")
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func linkTLS(q url.Values) *config.TLS {
	t := &config.TLS{ServerName: first(q.Get("sni"), q.Get("peer")), Fingerprint: q.Get("fp"), ALPN: list(q.Get("alpn"))}
	for _, k := range []string{"allowInsecure", "allow_insecure", "insecure"} {
		if v := q.Get(k); v == "1" || v == "true" {
			t.Insecure = true
		}
	}
	return t
}

func linkStream(s *config.Server, q url.Values, always bool) error {
	var err error
	switch q.Get("security") {
	case "tls":
		s.TLS = linkTLS(q)
		if s.TLS.ECH, err = echOf(q.Get("ech")); err != nil {
			return err
		}
	case "reality":
		s.TLS = linkTLS(q)
		s.TLS.Fingerprint = first(s.TLS.Fingerprint, "chrome")
		s.TLS.Reality = &config.Reality{Key: q.Get("pbk"), ShortID: q.Get("sid"), SpiderX: q.Get("spx"), MLDSA65: q.Get("pqv")}
	default:
		if always {
			s.TLS = linkTLS(q)
		}
	}
	t := &config.Transport{Path: q.Get("path"), Host: q.Get("host")}
	kind := first(q.Get("type"), "tcp")
	var mask *node
	if fm := q.Get("fm"); fm != "" {
		var m map[string]any
		if err := json.Unmarshal([]byte(fm), &m); err != nil {
			return errors.New("bad fm in the link")
		}
		if mask = newNode(m, "fm", &Result{}); kind != "kcp" && kind != "mkcp" {
			return errors.New("finalmask is not in the new engine yet")
		}
	}
	switch kind {
	case "kcp", "mkcp":
		t = &config.Transport{Type: "mkcp", KCP: &stream.KCP{}}
		t.KCP.MTU, _ = strconv.Atoi(q.Get("mtu"))
		t.KCP.TTI, _ = strconv.Atoi(q.Get("tti"))
		if mask != nil {
			if t.KCP.Masks, err = kcpMasks(mask); err != nil {
				return err
			}
			break
		}
		// older servers: the cipher next to the data, with the password if there is one, and the header in front
		t.KCP.Masks = []stream.KCPMask{{Value: q.Get("seed")}}
		if h := q.Get("headerType"); h != "" && h != "none" {
			m := stream.KCPMask{Header: h}
			if h == "dns" {
				m.Value = q.Get("host")
			}
			t.KCP.Masks = append(t.KCP.Masks, m)
		}
	case "tcp", "raw":
		switch h := q.Get("headerType"); h {
		case "", "none":
			return nil
		case "http":
			comma := func(s string) []string { return strings.FieldsFunc(s, func(r rune) bool { return r == ',' }) }
			x := &stream.HTTPHeader{Paths: comma(q.Get("path"))}
			if hosts := comma(q.Get("host")); len(hosts) > 0 { // the rest as other programs do it
				x.Headers = map[string][]string{"Host": hosts, "User-Agent": {browser.UserAgent()}, "Accept-Encoding": {"gzip, deflate"}, "Connection": {"keep-alive"}, "Pragma": {"no-cache"}}
			}
			t = &config.Transport{Type: "http-header", Header: x}
		default:
			return fmt.Errorf("the header %s of TCP is not in the new engine", h)
		}
	case "ws", "httpupgrade":
		t.Type = kind
	case "grpc":
		t.Type, t.ServiceName, t.MultiMode, t.Host = kind, q.Get("serviceName"), q.Get("mode") == "multi", q.Get("authority")
	case "h2", "http":
		t.Type = "http"
	case "xhttp", "splithttp":
		m := map[string]any{"path": t.Path, "host": t.Host, "mode": q.Get("mode")}
		if e := q.Get("extra"); e != "" {
			var extra map[string]any
			if err := json.Unmarshal([]byte(e), &extra); err != nil {
				return errors.New("bad extra in the link")
			}
			m["extra"] = extra
		}
		if err := xhttp(newNode(m, "extra", &Result{}), t); err != nil {
			return err
		}
	default:
		return fmt.Errorf("the transport %s is not in the new engine yet", kind)
	}
	s.Transport = t
	return nil
}

// plainSS turns all forms of ss:// into ss://method:password@host:port.
func plainSS(raw string) (string, error) {
	body, tail := raw[len("ss://"):], ""
	if i := strings.IndexAny(body, "?#"); i >= 0 {
		body, tail = body[:i], body[i:]
	}
	body = strings.TrimSuffix(body, "/")
	user, host, ok := cutLast(body, "@")
	if !ok { // everything is in base64
		b, err := config.Base64(body)
		if err != nil {
			return "", errors.New("bad link")
		}
		if user, host, ok = cutLast(string(b), "@"); !ok {
			return "", errors.New("bad link")
		}
	} else if s, err := url.PathUnescape(user); err == nil {
		user = s
	}
	if !strings.Contains(user, ":") {
		b, err := config.Base64(user)
		if err != nil {
			return "", errors.New("bad link")
		}
		user = string(b)
	}
	method, password, _ := strings.Cut(user, ":")
	return "ss://" + url.UserPassword(method, password).String() + "@" + host + tail, nil
}

// firstPort: the address of Hysteria 2 may have a list of ports, "host:443,5000-6000", which is not a URL. The first stays, the
// whole list goes to the option mport.
func firstPort(raw string) string {
	start := strings.Index(raw, "://") + 3
	end := len(raw)
	if i := strings.IndexAny(raw[start:], "/?#"); i >= 0 {
		end = start + i
	}
	at := strings.LastIndex(raw[start:end], ":")
	if at < 0 || !strings.ContainsAny(raw[start+at:end], ",-") || strings.ContainsAny(raw[start+at:end], "@]") {
		return raw
	}
	ports := raw[start+at+1 : end]
	tail := strings.TrimPrefix(raw[end:], "/")
	query, name, _ := strings.Cut(strings.TrimPrefix(tail, "?"), "#")
	if strings.HasPrefix(tail, "#") {
		query, name = "", tail[1:]
	}
	if query != "" {
		query += "&"
	}
	return raw[:start+at+1] + ports[:strings.IndexAny(ports, ",-")] + "/?" + query + "mport=" + url.QueryEscape(ports) + "#" + name
}

func cutLast(s, sep string) (string, string, bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// vmessJSON is the link of v2rayN: base64 of a JSON object.
func (r *Result) vmessJSON(b []byte, id string) (s config.Server, err error) {
	var m map[string]any
	if err = json.Unmarshal(b, &m); err != nil {
		return s, errors.New("bad link")
	}
	n := newNode(m, "link "+id, r)
	s = config.Server{Protocol: config.VMess, Name: n.text("ps"), Address: n.text("add"), Port: n.port("port"), UUID: n.text("id"), Security: n.text("scy", "security")}
	q := url.Values{}
	for from, to := range map[string]string{"net": "type", "type": "headerType", "host": "host", "path": "path", "tls": "security", "sni": "sni", "alpn": "alpn", "fp": "fp",
		"pbk": "pbk", "sid": "sid", "extra": "extra"} {
		if v := n.text(from); v != "" {
			q.Set(to, v)
		}
	}
	switch q.Get("type") { // the field "type" has other meanings there
	case "grpc":
		q.Set("serviceName", q.Get("path"))
		q.Set("mode", q.Get("headerType"))
	case "xhttp", "splithttp":
		q.Set("mode", q.Get("headerType"))
	}
	if s.Address == "" || s.Port == 0 {
		return s, errors.New("no address or port")
	}
	return s, linkStream(&s, q, false)
}
