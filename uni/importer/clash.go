package importer

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/parewes/uniconnect-core/v2/uni/config"
	"github.com/parewes/uniconnect-core/v2/uni/proto/wg"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
)

// Clash reads entries of "proxies" of a Clash / mihomo config, already decoded from YAML or JSON. The names become ids.
func Clash(proxies []map[string]any) *Result {
	r := &Result{}
	for i, m := range proxies {
		n := newNode(m, first(plain(m["name"]), strconv.Itoa(i)), r)
		s, err := r.clash(n)
		s.Name = plain(m["name"])
		r.add(n, s, err)
	}
	return r
}

func split(s string) (string, uint16) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return s, 0
	}
	n, _ := strconv.ParseUint(port, 10, 16)
	return host, uint16(n)
}

func (r *Result) clash(n *node) (s config.Server, err error) {
	s = config.Server{Address: n.text("server"), Port: n.port("port"), UUID: n.text("uuid"), Password: n.text("password"), Username: n.text("username"),
		Via: n.text("dialer-proxy")}
	n.skip("name", "tfo", "fast-open", "mptcp", "udp")
	if v := n.text("ip-version"); v != "" && v != "dual" {
		r.warn("%s.ip-version is not supported and has no effect", n.path)
	}
	if m := n.sub("smux"); m != nil && m.yes("enabled") {
		s.Multiplex = &config.Multiplex{Protocol: m.text("protocol"), MaxConnections: m.whole("max-connections"), MinStreams: m.whole("min-streams"),
			MaxStreams: m.whole("max-streams"), Padding: m.yes("padding"), OnlyTCP: m.yes("only-tcp")}
		m.skip("statistic")
		if err = brutal(m.sub("brutal-opts")); err != nil {
			return
		}
	}
	t := &config.TLS{ServerName: n.text("servername", "sni", "peer"), ALPN: n.list("alpn"), Fingerprint: n.text("client-fingerprint"), Insecure: n.yes("skip-cert-verify")}
	if n.yes("disable-sni") {
		r.warn("%s: disable-sni is not supported, the name will be sent", n.path)
	}
	if t.Pins, err = pins(n.list("fingerprint")); err != nil {
		return
	}
	if o := n.sub("reality-opts"); o != nil && o.text("public-key") != "" {
		t.Reality = &config.Reality{Key: o.text("public-key"), ShortID: o.text("short-id")}
		o.skip("support-x25519mlkem768")
	}
	if e := n.sub("ech-opts"); e != nil && e.yes("enable") {
		t.ECH = &config.ECH{Config: e.text("config"), Name: e.text("query-server-name")}
	}
	secure := n.yes("tls") || t.Reality != nil
	switch typ := strings.ToLower(n.text("type")); typ {
	case "vless":
		s.Protocol, s.Flow, s.Encryption = config.VLESS, n.text("flow"), n.text("encryption")
		s.PlainUDP = r.encoding(n)
	case "vmess":
		s.Protocol, s.Security, s.PlainUDP = config.VMess, n.text("cipher"), r.encoding(n)
		if n.whole("alterId") > 0 {
			r.warn("%s: alterId is ignored, servers accept only the AEAD header", n.path)
		}
	case "trojan":
		s.Protocol, secure = config.Trojan, true
		if o := n.sub("ss-opts"); o != nil && o.yes("enabled") {
			return s, errors.New("Trojan with Shadowsocks inside is not in the new engine yet")
		}
	case "ss":
		s.Protocol, s.Method = config.Shadowsocks, n.text("cipher")
		if p := n.text("plugin"); p != "" {
			if err = plugin(p, n.sub("plugin-opts"), t.Fingerprint, &s); err != nil {
				return
			}
		}
		if s.UDPOverTCP = n.yes("udp-over-tcp"); s.UDPOverTCP && n.whole("udp-over-tcp-version") != 2 {
			return s, errors.New("UDP over TCP of version 1 is not in the new engine")
		}
		n.skip("udp-over-tcp-version")
		return s, nil
	case "socks5":
		s.Protocol = config.SOCKS
	case "http":
		s.Protocol = config.HTTP
	case "hysteria2", "hy2":
		s.Protocol, secure = config.Hysteria, true
		h := &config.Hysteria2{Obfs: n.text("obfs"), ObfsPassword: n.text("obfs-password"), GeckoMin: n.whole("obfs-min-packet-size"),
			GeckoMax: n.whole("obfs-max-packet-size"), Up: rate(n.text("up")), Down: rate(n.text("down")), BBRProfile: n.text("bbr-profile")}
		h.Ports = n.list("ports")
		low, high, _ := strings.Cut(n.text("hop-interval"), "-")
		h.HopMin, h.HopMax = seconds(low), seconds(high)
		s.Password = first(s.Password, n.text("auth"))
		s.Hysteria2 = h
		n.skip("cwnd", "udp-mtu", "initial-stream-receive-window", "max-stream-receive-window", "initial-connection-receive-window", "max-connection-receive-window")
	case "tuic":
		if n.text("token") != "" {
			return s, errors.New("TUIC v4 is not in the new engine")
		}
		s.Protocol, secure = config.Tuic, true
		s.TUIC = &config.TUIC{Congestion: strings.ReplaceAll(n.text("congestion-controller"), "-", "_"), UDPStreams: n.text("udp-relay-mode") == "quic",
			EarlyData: n.yes("reduce-rtt"), Heartbeat: n.whole("heartbeat-interval")}
		if ip := n.text("ip"); ip != "" { // the address, when server is only a name for TLS
			t.ServerName, s.Address = first(t.ServerName, s.Address), ip
		}
		n.skip("request-timeout", "max-udp-relay-packet-size", "max-open-streams", "cwnd", "max-datagram-frame-size", "udp-over-stream-version")
	case "anytls":
		s.Protocol, secure = config.AnyTLSProto, true
		s.AnyTLS = &config.AnyTLS{IdleTimeout: n.whole("idle-session-timeout"), MinIdle: n.whole("min-idle-session")}
		n.skip("idle-session-check-interval")
	case "wireguard":
		s.Protocol = config.WireGuardP
		w := &config.WireGuard{PrivateKey: n.text("private-key"), Addresses: append(n.list("ip"), n.list("ipv6")...), MTU: n.whole("mtu"), Amnezia: amnezia(n.sub("amnezia-wg-option"))}
		n.skip("workers", "remote-dns-resolve", "dns", "ip-stack", "refresh-server-ip-interval")
		keep := n.whole("persistent-keepalive")
		peer := func(p *node) config.Peer {
			return config.Peer{Address: p.text("server"), Port: p.port("port"), PublicKey: p.text("public-key"), PreSharedKey: p.text("pre-shared-key"),
				AllowedIPs: p.list("allowed-ips"), Reserved: reserved(p.find("reserved")), Keepalive: keep}
		}
		for _, p := range n.objects("peers") {
			w.Peers = append(w.Peers, peer(p))
		}
		if len(w.Peers) == 0 {
			w.Peers = []config.Peer{peer(n)}
		}
		s.WireGuard, s.Address, s.Port = w, "", 0
		return s, nil
	default:
		if known, err := r.clashVPN(n, typ, &s); known {
			return s, err
		}
		known, needs, err := r.clashThird(n, typ, &s, t)
		switch {
		case !known:
			return s, fmt.Errorf("%s: %w", typ, errUnsupported)
		case needs:
			s.TLS = t
		}
		return s, err
	}
	if secure {
		s.TLS = t
	}
	s.Transport, err = clashTransport(n)
	return
}

// encoding says whether UDP has to go one peer per connection.
func (r *Result) encoding(n *node) bool {
	switch e := n.text("packet-encoding"); {
	case e == "xudp", n.yes("xudp"), e == "" && n.text("type") == "vless":
		return false
	case e == "packetaddr", n.yes("packet-addr"):
		r.warn("%s: packet encoding packetaddr is replaced with plain UDP", n.path)
	}
	return true
}

func clashTransport(n *node) (*config.Transport, error) {
	t := &config.Transport{}
	switch network := strings.ToLower(n.text("network")); network {
	case "", "tcp":
		return nil, nil
	case "ws":
		c := n.sub("ws-opts")
		t.Type, t.Path = "ws", first(c.text("path"), n.text("ws-path"))
		if c.yes("v2ray-http-upgrade") {
			t.Type = "httpupgrade"
		}
		c.skip("v2ray-http-upgrade-fast-open")
		t.Host, t.Headers = c.headers("headers")
		if h, more := n.headers("ws-headers"); h != "" || more != nil {
			t.Host, t.Headers = h, more
		}
		t.EarlyData, t.EarlyDataHeader = c.whole("max-early-data"), c.text("early-data-header-name")
	case "http":
		c := n.sub("http-opts")
		t.Type, t.Header = "http-header", &stream.HTTPHeader{Method: c.text("method"), Paths: c.list("path"), Headers: lists(c.sub("headers"))}
		if t.Header.Headers == nil {
			t.Header.Headers = map[string][]string{}
		}
		if len(t.Header.Headers["Host"]) == 0 {
			t.Header.Headers["Host"] = []string{first(n.text("servername", "sni"), n.text("server"))}
		}
	case "grpc":
		c := n.sub("grpc-opts")
		t.Type, t.ServiceName = "grpc", c.text("grpc-service-name")
		c.skip("grpc-user-agent", "ping-interval", "max-connections", "min-streams", "max-streams")
	case "h2":
		c := n.sub("h2-opts")
		t.Type, t.Path = "http", c.text("path")
		if l := c.list("host"); len(l) > 0 {
			t.Host = l[0]
		}
	case "xhttp":
		c := n.sub("xhttp-opts")
		t.Type, t.Path, t.Host = "xhttp", c.text("path"), c.text("host")
		_, t.Headers = c.headers("headers")
		x := &stream.XHTTP{Mode: c.text("mode"), XPaddingObfsMode: c.yes("x-padding-obfs-mode"), XPaddingKey: c.text("x-padding-key"), XPaddingHeader: c.text("x-padding-header"),
			XPaddingPlacement: c.text("x-padding-placement"), XPaddingMethod: c.text("x-padding-method"), UplinkHTTPMethod: c.text("uplink-http-method"),
			SessionIDPlacement: c.text("session-placement"), SessionIDKey: c.text("session-key"), SessionIDTable: c.text("session-table"), SeqPlacement: c.text("seq-placement"),
			SeqKey: c.text("seq-key"), UplinkDataPlacement: c.text("uplink-data-placement"), UplinkDataKey: c.text("uplink-data-key"), NoGRPCHeader: c.yes("no-grpc-header")}
		var err error
		span := func(to *stream.Range, from *node, key string) {
			if e := to.UnmarshalJSON([]byte(strconv.Quote(from.text(key)))); e != nil {
				err = errors.Join(err, e)
			}
		}
		span(&x.XPaddingBytes, c, "x-padding-bytes")
		span(&x.SessionIDLength, c, "session-length")
		span(&x.UplinkChunkSize, c, "uplink-chunk-size")
		span(&x.ScMaxEachPostBytes, c, "sc-max-each-post-bytes")
		span(&x.ScMinPostsIntervalMs, c, "sc-min-posts-interval-ms")
		if m := c.sub("reuse-settings"); m != nil {
			span(&x.Xmux.MaxConcurrency, m, "max-concurrency")
			span(&x.Xmux.MaxConnections, m, "max-connections")
			span(&x.Xmux.CMaxReuseTimes, m, "c-max-reuse-times")
			span(&x.Xmux.HMaxRequestTimes, m, "h-max-request-times")
			span(&x.Xmux.HMaxReusableSecs, m, "h-max-reusable-secs")
			x.Xmux.HKeepAlivePeriod = m.whole("h-keep-alive-period")
		}
		if c.find("download-settings") != nil {
			err = errors.Join(err, errors.New("download-settings of Clash are not in the new engine yet"))
		}
		t.XHTTP = x
		return t, err
	default:
		return nil, fmt.Errorf("the transport %s is not in the new engine yet", network)
	}
	return t, nil
}

func amnezia(n *node) *wg.Amnezia {
	if n == nil {
		return nil
	}
	a := &wg.Amnezia{Version: n.whole("version"), JC: n.whole("jc"), JMin: n.whole("jmin"), JMax: n.whole("jmax"),
		S1: n.whole("s1"), S2: n.whole("s2"), S3: n.whole("s3"), S4: n.whole("s4"),
		H1: n.text("h1"), H2: n.text("h2"), H3: n.text("h3"), H4: n.text("h4"),
		I1: n.text("i1"), I2: n.text("i2"), I3: n.text("i3"), I4: n.text("i4"), I5: n.text("i5"),
		J1: n.text("j1"), J2: n.text("j2"), J3: n.text("j3"), ITime: int64(n.whole("itime")),
		HeaderProtectionKey: n.text("header-protection-key"), ContentPaddingAddition: n.text("content-padding-addition"),
		RekeyAfterTime: n.text("rekey-after-time"), RekeyTimeout: n.text("rekey-timeout"), RejectAfterTime: n.text("reject-after-time"),
		KeepaliveTimeout: n.text("keepalive-timeout"), MaxHandshakeAttempts: n.text("max-handshake-attempts"),
		RandomTrailers: n.yes("random-trailers"), DisableCookies: n.yes("disable-cookies")}
	for _, h := range []*string{&a.H1, &a.H2, &a.H3, &a.H4} {
		if *h == "0" { // "not set"
			*h = ""
		}
	}
	return a
}

// rate reads "100 Mbps", "10 MBps" or a number of megabits; the result is in bytes per second.
func rate(s string) uint64 {
	s = strings.TrimSpace(s)
	i := 0
	for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
		i++
	}
	n, _ := strconv.ParseFloat(s[:i], 64)
	unit := strings.TrimSpace(s[i:])
	scale := 1e6 // megabits
	switch strings.ToLower(strings.TrimRight(unit, "bBpPsS/")) {
	case "k":
		scale = 1e3
	case "g":
		scale = 1e9
	case "t":
		scale = 1e12
	case "":
		if unit != "" { // "bps"
			scale = 1
		}
	}
	if !strings.Contains(unit, "Bp") && !strings.Contains(unit, "B/") {
		scale /= 8
	}
	return uint64(n * scale)
}

// ClashJSON reads {"proxies": […]} or a list of proxies.
func ClashJSON(raw []byte) (*Result, error) {
	var doc struct {
		Proxies []map[string]any `json:"proxies"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		if err2 := json.Unmarshal(raw, &doc.Proxies); err2 != nil {
			return nil, fmt.Errorf("decode config: %w", err)
		}
	}
	return Clash(doc.Proxies), nil
}
