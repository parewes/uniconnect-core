package importer

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/parewes/uniconnect-core/v2/uni/config"
)

// The less common protocols, from all three kinds of sources.

func obfs(mode, host string) (*config.Transport, error) {
	switch mode {
	case "", "none":
		return nil, nil
	case "http", "tls":
		return &config.Transport{Type: "obfs-" + mode, Host: first(host, "bing.com")}, nil
	}
	return nil, fmt.Errorf("unknown obfs mode %q", mode)
}

// plugin turns the options of a plugin of Shadowsocks (SIP003), as Clash writes them, into a transport.
func plugin(name string, o *node, fingerprint string, s *config.Server) (err error) {
	tls := func() {
		s.TLS = &config.TLS{ServerName: o.text("host"), Insecure: o.yes("skip-cert-verify")}
		s.TLS.Pins, err = pins(o.list("fingerprint"))
	}
	switch strings.ToLower(name) {
	case "obfs", "obfs-local", "simple-obfs":
		if s.Transport, err = obfs(o.text("mode"), o.text("host")); s.Transport == nil && err == nil {
			err = errors.New("the plugin obfs has no mode") // without it the server would get something else
		}
	case "v2ray-plugin", "gost-plugin":
		if mode := o.text("mode"); mode != "websocket" && mode != "" {
			return fmt.Errorf("%s in the mode %s is not in the new engine yet", name, mode)
		}
		t := &config.Transport{Type: "ws", Path: first(o.text("path"), "/"), Host: first(o.text("host"), "bing.com")}
		if o.yes("v2ray-http-upgrade") {
			t.Type = "httpupgrade"
		}
		o.skip("v2ray-http-upgrade-fast-open")
		if o.yes("tls") {
			tls()
			s.TLS.ServerName = t.Host
		} else {
			o.skip("skip-cert-verify", "fingerprint")
		}
		if h, more := o.headers("headers"); h != "" || more != nil {
			t.Headers = more
			if h != "" {
				if t.Host = h; s.TLS != nil {
					s.TLS.ServerName = h
				}
			}
		}
		if o.find("mux") == nil || o.yes("mux") {
			t.Mux = map[string]string{"v2ray-plugin": "v2ray", "gost-plugin": "gost"}[strings.ToLower(name)]
		}
		s.Transport = t
	case "shadow-tls":
		tls()
		s.TLS.Fingerprint, s.TLS.ALPN = fingerprint, o.list("alpn")
		s.Transport = &config.Transport{Type: "shadowtls", Password: o.text("password"), Version: o.whole("version")}
		if s.Transport.Version == 0 {
			s.Transport.Version = 2
		}
	case "restls":
		tls()
		s.TLS.Fingerprint = fingerprint
		s.Transport = &config.Transport{Type: "restls", Password: o.text("password"), Hint: o.text("version-hint"), Script: o.text("restls-script")}
	default:
		return fmt.Errorf("the plugin %s is not in the new engine yet", name)
	}
	return
}

// sip003 reads "obfs=http;obfs-host=example.com" into the names of Clash.
func sip003(name, options string) map[string]any {
	m := map[string]any{}
	item, key := &strings.Builder{}, ""
	end := func() {
		k, v := key, item.String()
		if k == "" {
			k, v = v, "true"
		}
		if k = strings.TrimSpace(k); k != "" {
			m[k] = v
		}
		item.Reset()
		key = ""
	}
	for i := 0; i < len(options); i++ {
		switch c := options[i]; {
		case c == '\\' && i+1 < len(options):
			i++
			item.WriteByte(options[i])
		case c == ';':
			end()
		case c == '=' && key == "":
			key = item.String()
			item.Reset()
		default:
			item.WriteByte(c)
		}
	}
	end()
	move := func(from, to string) {
		if v, ok := m[from]; ok {
			delete(m, from)
			m[to] = v
		}
	}
	switch name {
	case "obfs-local", "simple-obfs", "obfs":
		m["mode"] = "http" // unless it says otherwise
		move("obfs", "mode")
		move("obfs-host", "host")
	case "v2ray-plugin", "gost-plugin":
		if v, ok := m["mux"]; ok {
			m["mux"] = v != "0"
		}
		if _, ok := m["host"]; !ok && name == "v2ray-plugin" {
			m["host"] = "cloudfront.com"
		}
	}
	return m
}

// ---------- sing-box ----------

// singboxThird reports whether it knows the type.
func singboxThird(n *node, typ string, s *config.Server) (known bool, err error) {
	switch typ {
	case "dnstt":
		s.Protocol = config.DNSTTProto
		s.DNSTT = &config.DNSTT{Domain: n.text("domain"), PublicKey: n.text("public_key"), Resolver: n.text("resolver"), ServerName: n.text("tls_server_name"),
			Insecure: n.yes("tls_insecure"), Senders: n.whole("senders")}
	case "ssh":
		s.Protocol, s.SSH = config.SSHProto, &config.SSH{PrivateKey: strings.Join(n.list("private_key"), "\n"), Passphrase: n.text("private_key_passphrase"),
			HostKeys: n.list("host_key"), ClientVersion: n.text("client_version")}
		if k, ok := n.find("private_key").(string); ok { // a key has no commas, but let us not cut it
			s.SSH.PrivateKey = k
		}
		if s.Port == 0 {
			s.Port = 22
		}
	case "snell":
		s.Protocol, s.Password = config.SnellProto, n.text("psk")
		s.Snell = &config.Snell{Version: n.whole("version"), Mode: n.text("mode"), Reuse: n.yes("reuse")}
		s.Transport, err = obfs(n.text("obfs_mode"), n.text("obfs_host"))
	case "naive":
		s.Protocol, s.Naive = config.NaiveProto, &config.Naive{QUIC: n.yes("quic")}
		if h, more := n.headers("extra_headers"); h != "" || more != nil {
			s.Naive.Headers = more
		}
		if v := n.text("quic_congestion_control"); v != "" && v != "bbr" {
			n.r.warn("%s: congestion control %s is replaced with bbr", n.path, v)
		}
	case "shadowtls":
		s.Protocol = config.Pipe
		s.Transport = &config.Transport{Type: "shadowtls", Password: s.Password, Version: max(1, n.whole("version"))}
		s.Password = ""
	case "hysteria":
		s.Protocol, s.Password = config.HysteriaV1, n.text("auth_str")
		h := &config.Hysteria1{Auth: n.text("auth"), Ports: n.list("server_ports"), HopMin: seconds(n.text("hop_interval")), Obfs: n.text("obfs"),
			Up: uint64(n.whole("up_mbps")) * 125000, Down: uint64(n.whole("down_mbps")) * 125000}
		if v := n.text("up"); v != "" {
			h.Up = rate(v)
		}
		if v := n.text("down"); v != "" {
			h.Down = rate(v)
		}
		n.skip("recv_window_conn", "recv_window", "disable_mtu_discovery")
		s.Hysteria1 = h
	default:
		return false, nil
	}
	return true, err
}

// overTCP reads "udp_over_tcp": true or an object.
func overTCP(n *node) (bool, error) {
	version := 2
	on := n.yes("udp_over_tcp")
	if o := n.sub("udp_over_tcp"); o != nil {
		if on = o.yes("enabled"); o.whole("version") > 0 {
			version = o.whole("version")
		}
	}
	if on && version != 2 {
		return false, errors.New("UDP over TCP of version 1 is not in the new engine")
	}
	return on, nil
}

// ---------- Clash ----------

func (r *Result) clashThird(n *node, typ string, s *config.Server, t *config.TLS) (known, secure bool, err error) {
	switch typ {
	case "ssr":
		s.Protocol, s.Method = config.ShadowsocksR, n.text("cipher")
		s.SSR = &config.SSR{Protocol: n.text("protocol"), ProtocolParam: n.text("protocol-param"), Obfs: n.text("obfs"), ObfsParam: n.text("obfs-param")}
	case "ssh":
		s.Protocol = config.SSHProto
		s.SSH = &config.SSH{PrivateKey: n.text("private-key"), Passphrase: n.text("private-key-passphrase"), HostKeys: n.list("host-key")}
		if k := s.SSH.PrivateKey; k != "" && !strings.Contains(k, "PRIVATE KEY") {
			return true, false, errors.New("a private key in a file is not in the new engine yet")
		}
	case "snell":
		s.Protocol, s.Password = config.SnellProto, n.text("psk")
		s.Snell = &config.Snell{Version: max(1, n.whole("version")), Mode: n.text("mode"), Reuse: n.yes("reuse")} // Clash takes 1 for granted
		if o := n.sub("obfs-opts"); o != nil {
			switch mode := o.text("mode"); mode {
			case "shadow-tls", "restls":
				err = plugin(mode, o, t.Fingerprint, s)
			default:
				s.Transport, err = obfs(mode, o.text("host"))
			}
		}
	case "hysteria":
		s.Protocol, secure = config.HysteriaV1, true
		h := &config.Hysteria1{Auth: n.text("auth"), Obfs: n.text("obfs"), Up: rate(n.text("up")), Down: rate(n.text("down")), Ports: n.list("ports"), HopMin: n.whole("hop-interval")}
		s.Password = n.text("auth-str", "auth_str")
		if v := n.whole("up-speed"); v > 0 {
			h.Up = uint64(v) * 125000
		}
		if v := n.whole("down-speed"); v > 0 {
			h.Down = uint64(v) * 125000
		}
		switch p := first(n.text("obfs-protocol"), n.text("protocol")); p {
		case "", "udp":
		case "wechat-video":
			h.WeChat = true
		default:
			return true, true, fmt.Errorf("Hysteria over %s is not in the new engine", p)
		}
		n.skip("recv-window-conn", "recv-window", "disable-mtu-discovery")
		s.Hysteria1 = h
	case "mieru":
		s.Protocol = config.MieruProto
		s.Mieru = &config.Mieru{Ports: n.text("port-range"), UDP: strings.EqualFold(n.text("transport"), "UDP"), Multiplexing: n.text("multiplexing"),
			Handshake: n.text("handshake-mode"), Pattern: n.text("traffic-pattern")}
	case "sudoku":
		s.Protocol, s.Password, s.Method = config.SudokuProto, n.text("key"), n.text("aead-method")
		err = sudoku(n, s)
	case "trusttunnel":
		s.Protocol, secure = config.Trust, true
		s.TrustTunnel = &config.TrustTunnel{QUIC: n.yes("quic"), BBRProfile: n.text("bbr-profile")}
		if v := n.text("congestion-controller"); v != "" && v != "bbr" {
			r.warn("%s: congestion control %s is replaced with bbr", n.path, v)
		}
		n.skip("health-check", "max-connections", "min-streams", "max-streams", "cwnd")
	case "gost-relay":
		s.Protocol, secure = config.GostRelay, n.yes("tls")
		if n.yes("forward") {
			return true, secure, errors.New("a relay to one fixed place is not in the new engine")
		}
		if n.yes("mux") {
			s.Transport = &config.Transport{Type: "raw", Mux: "gost"}
		}
	default:
		return false, false, nil
	}
	return true, secure, err
}

func sudoku(n *node, s *config.Server) error {
	x := &config.Sudoku{TableType: n.text("table-type"), Tables: n.list("custom-tables"), PathRoot: n.text("path-root")}
	if one := n.text("custom-table"); len(x.Tables) == 0 && one != "" {
		x.Tables = []string{one}
	}
	percent := func(key string) *int {
		if n.find(key) == nil {
			return nil
		}
		v := n.whole(key)
		return &v
	}
	x.PaddingMin, x.PaddingMax = percent("padding-min"), percent("padding-max")
	x.Packed = n.find("enable-pure-downlink") != nil && !n.yes("enable-pure-downlink")
	x.NoMask = n.find("http-mask") != nil && !n.yes("http-mask")
	mode, mux := n.text("http-mask-mode"), first(n.text("http-mask-multiplex"), n.text("multiplex"))
	n.skip("http-mask-tls", "http-mask-host")
	if o := n.sub("httpmask"); o != nil {
		x.NoMask = o.yes("disable")
		mode, mux, x.PathRoot = first(o.text("mode"), mode), first(o.text("multiplex"), mux), first(o.text("path-root"), x.PathRoot)
		o.skip("tls", "host")
	}
	if !x.NoMask && mode != "" && mode != "legacy" {
		return fmt.Errorf("Sudoku inside of HTTP (%s) is not in the new engine yet", mode)
	}
	if mux == "on" {
		return errors.New("Sudoku with multiplexing is not in the new engine yet")
	}
	s.Sudoku = x
	return nil
}

// ---------- links ----------

func flag(q url.Values, keys ...string) bool {
	for _, k := range keys {
		if v := strings.ToLower(q.Get(k)); v == "1" || v == "true" {
			return true
		}
	}
	return false
}

// linkThird reads the link of a less common protocol.
func linkThird(scheme string, u *url.URL, q url.Values, s *config.Server) (known bool, err error) {
	if linkVPN(scheme, u, q, s) {
		return true, nil
	}
	user := u.User.Username()
	password, _ := u.User.Password()
	switch scheme {
	case "ssh":
		s.Protocol, s.Username, s.Password = config.SSHProto, user, password
		s.SSH = &config.SSH{PrivateKey: first(q.Get("key"), q.Get("privateKey")), HostKeys: nonEmpty(first(q.Get("hostKey"), q.Get("host-key")))}
		if s.Port == 0 {
			s.Port = 22
		}
	case "hysteria", "hy":
		s.Protocol, s.Password, s.TLS = config.HysteriaV1, first(q.Get("auth"), user), linkTLS(q)
		s.Hysteria1 = &config.Hysteria1{Up: rate(first(q.Get("upmbps"), q.Get("up"), "50")), Down: rate(first(q.Get("downmbps"), q.Get("down"), "100")), Ports: nonEmpty(q.Get("mport"))}
		if obfs := q.Get("obfsParam"); obfs != "" || q.Get("obfs") != "xplus" {
			s.Hysteria1.Obfs = first(obfs, q.Get("obfs"))
		}
		switch p := q.Get("protocol"); p {
		case "", "udp":
		case "wechat-video":
			s.Hysteria1.WeChat = true
		default:
			err = fmt.Errorf("Hysteria over %s is not in the new engine", p)
		}
	case "mieru", "mierus":
		s.Protocol, s.Username, s.Password = config.MieruProto, user, password
		s.Mieru = &config.Mieru{UDP: strings.EqualFold(first(q.Get("protocol"), q.Get("transport")), "UDP"), Multiplexing: q.Get("multiplexing"), Handshake: q.Get("handshake-mode"),
			Pattern: q.Get("traffic-pattern"), Ports: q.Get("port-range")}
		if p := q.Get("port"); p != "" { // the link of mieru itself has the ports here
			if strings.Contains(p, "-") {
				s.Mieru.Ports = p
			} else if n, e := strconv.ParseUint(p, 10, 16); e == nil {
				s.Port = uint16(n)
			}
		}
	case "trusttunnel", "tt":
		s.Protocol, s.Username, s.Password, s.TLS = config.Trust, user, password, linkTLS(q)
		s.TrustTunnel = &config.TrustTunnel{QUIC: flag(q, "quic")}
	case "naive+https", "naive+quic", "naive":
		s.Protocol, s.Username, s.Password, s.TLS = config.NaiveProto, user, password, linkTLS(q)
		s.Naive = &config.Naive{QUIC: scheme == "naive+quic"}
		if s.Port == 0 {
			s.Port = 443
		}
	case "snell":
		s.Protocol, s.Password = config.SnellProto, first(q.Get("psk"), user)
		s.Snell = &config.Snell{}
		s.Snell.Version, _ = strconv.Atoi(q.Get("version"))
		s.Transport, err = obfs(q.Get("obfs"), first(q.Get("obfs-host"), q.Get("host")))
	default:
		return false, nil
	}
	return true, err
}

// linkSSR: host:port:protocol:method:obfs:password/?obfsparam=…, all of it and some parts in base64.
func linkSSR(body string) (s config.Server, err error) {
	bad := errors.New("bad link")
	b, err := config.Base64(body)
	if err != nil {
		return s, bad
	}
	main, query, _ := strings.Cut(string(b), "/?")
	parts := strings.Split(main, ":")
	n := len(parts)
	if n < 6 {
		return s, bad
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return s, bad
	}
	text := func(v string) string {
		b, _ := config.Base64(v)
		return string(b)
	}
	port, err := strconv.ParseUint(parts[n-5], 10, 16)
	if err != nil {
		return s, bad
	}
	return config.Server{Protocol: config.ShadowsocksR, Name: text(q.Get("remarks")), Address: strings.Trim(strings.Join(parts[:n-5], ":"), "[]"), Port: uint16(port),
		Method: parts[n-3], Password: text(parts[n-1]),
		SSR: &config.SSR{Protocol: parts[n-4], ProtocolParam: text(q.Get("protoparam")), Obfs: parts[n-2], ObfsParam: text(q.Get("obfsparam"))}}, nil
}
