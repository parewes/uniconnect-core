package importer

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni/config"
)

// Core reads a config of the core as it has been so far: the format of sing-box with the outbound types "xray", "clash",
// "unblock" and "balance". Only servers and groups are taken; rules, DNS and inbounds belong to the next stages.
func Core(raw []byte) (*Result, error) {
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
		Endpoints []map[string]any `json:"endpoints"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	r := &Result{}
	unblock := map[string]*node{} // "unblock" is a layer in front of a server, not a server
	var rest []*node
	for i, m := range append(append([]map[string]any(nil), doc.Endpoints...), doc.Outbounds...) {
		tag := plain(m["tag"])
		if tag == "" {
			tag = strconv.Itoa(i)
		}
		n := newNode(m, tag, r)
		if n.text("type") == "unblock" {
			unblock[tag] = n
			continue
		}
		rest = append(rest, n)
	}
	for _, n := range rest {
		n.skip("tag")
		switch typ := n.text("type"); typ {
		case "direct", "block", "dns":
			continue
		case "selector", "urltest", "balance":
			g := config.Group{ID: n.path, Type: map[string]string{"selector": "select"}[typ], Members: n.list("outbounds"), Default: n.text("default"),
				URL: n.text("url"), Interval: n.text("interval")}
			if g.Type == "" {
				g.Type = typ
			}
			if n.text("strategy") == "round-robin" {
				g.Type = "round-robin"
			}
			g.Tolerance, g.Interrupt = n.whole("tolerance"), n.yes("interrupt_exist_connections")
			n.skip("idle_timeout")
			r.Groups = append(r.Groups, g)
		case "xray":
			first := len(r.Servers)
			r.xrayGroup(n)
			if raw := n.find("unblock"); raw != nil {
				plan, _ := json.Marshal(raw)
				for i := first; i < len(r.Servers); i++ {
					if r.Servers[i].Via == "" { // the others reach their server through one of these
						r.Servers[i].Unblock = plan
					}
				}
			}
			continue // has warned already
		case "clash":
			proxy := n.sub("proxy")
			if proxy == nil {
				r.warn("%s: no proxy inside", n.path)
				continue
			}
			s, err := r.clash(proxy)
			if raw := n.find("unblock"); raw != nil {
				s.Unblock, _ = json.Marshal(raw)
			}
			r.add(n, s, err)
		default:
			s, err := singbox(n, typ)
			if via := n.text("detour"); via != "" {
				if u := unblock[via]; u != nil {
					m := map[string]any{}
					for k, v := range u.m {
						if k != "type" && k != "tag" && k != "detour" {
							m[k] = v
						}
					}
					s.Unblock, _ = json.Marshal(m)
					via = plain(u.m["detour"])
				}
				s.Via = via
			}
			r.add(n, s, err)
		}
	}
	return r, nil
}

func (r *Result) add(n *node, s config.Server, err error) {
	if err != nil {
		r.warn("%s: %v, the server is left out", n.path, err)
		if r.Left == nil {
			r.Left = map[string]error{}
		}
		r.Left[n.path] = err
		return
	}
	s.ID = n.path
	n.unread()
	r.Servers = append(r.Servers, s)
}

var errUnsupported = errors.New("this protocol is not in the new engine yet")

func singbox(n *node, typ string) (s config.Server, err error) {
	s = config.Server{Address: n.text("server"), Port: n.port("server_port"), UUID: n.text("uuid"), Password: n.text("password"),
		Username: n.text("username", "user")}
	n.skip("network", "domain_resolver", "domain_strategy", "tcp_fast_open", "connect_timeout", "fallback_delay", "inet4_bind_address", "inet6_bind_address") // of the dialer: the next stages
	if s.TLS, err = singboxTLS(n.sub("tls")); err != nil {
		return
	}
	if s.Transport, err = singboxTransport(n.sub("transport")); err != nil {
		return
	}
	if mux := n.sub("multiplex"); mux != nil && mux.yes("enabled") {
		s.Multiplex = &config.Multiplex{Protocol: mux.text("protocol"), MaxConnections: mux.whole("max_connections"), MinStreams: mux.whole("min_streams"),
			MaxStreams: mux.whole("max_streams"), Padding: mux.yes("padding")}
		if err = brutal(mux.sub("brutal")); err != nil {
			return
		}
	}
	switch typ {
	case "vless", "vmess":
		s.Protocol = typ
		s.Flow, s.Security = n.text("flow"), n.text("security")
		switch e := n.text("packet_encoding"); e {
		case "", "xudp":
			_, set := n.m["packet_encoding"] // VLESS without the field has XUDP, with an empty one it has not
			s.PlainUDP = e == "" && (typ == "vmess" || set)
		default:
			n.r.warn("%s: packet encoding %s is replaced with plain UDP", n.path, e)
			s.PlainUDP = true
		}
		if n.whole("alter_id") > 0 {
			n.r.warn("%s: alter_id is ignored, servers accept only the AEAD header", n.path)
		}
	case "trojan":
		s.Protocol = config.Trojan
	case "shadowsocks":
		s.Protocol, s.Method = config.Shadowsocks, n.text("method")
		options := n.text("plugin_opts")
		if p := n.text("plugin"); p != "" {
			o := newNode(sip003(p, options), n.path+".plugin_opts", n.r)
			n.subs = append(n.subs, o)
			if err = plugin(p, o, "", &s); err != nil {
				return
			}
		}
		s.UDPOverTCP, err = overTCP(n)
	case "socks":
		s.Protocol = config.SOCKS
		if v := n.text("version"); v != "" && v != "5" {
			return s, fmt.Errorf("SOCKS%s is not in the new engine yet", v)
		}
	case "http":
		s.Protocol = config.HTTP
	case "hysteria2":
		s.Protocol = config.Hysteria
		h := &config.Hysteria2{Ports: n.list("server_ports"), Up: uint64(n.whole("up_mbps")) * 125000, Down: uint64(n.whole("down_mbps")) * 125000,
			BBRProfile: n.text("bbr_profile")}
		h.HopMin, h.HopMax = seconds(n.text("hop_interval")), seconds(n.text("hop_interval_max"))
		if o := n.sub("obfs"); o != nil {
			h.Obfs, h.ObfsPassword, h.GeckoMin, h.GeckoMax = o.text("type"), o.text("password"), o.whole("min_packet_size"), o.whole("max_packet_size")
		}
		s.Hysteria2 = h
		if !n.yes("disable_chrome_parrot") && h.Obfs == "" && s.TLS != nil && s.TLS.Fingerprint == "" {
			s.TLS.Fingerprint = "chrome" // sing-box does so unless told not to
		}
	case "tuic":
		s.Protocol = config.Tuic
		s.TUIC = &config.TUIC{Congestion: n.text("congestion_control"), UDPStreams: n.text("udp_relay_mode") == "quic", EarlyData: n.yes("zero_rtt_handshake"),
			Heartbeat: int(length(n.text("heartbeat")) / time.Millisecond)}
		if n.yes("udp_over_stream") {
			s.TUIC.UDPStreams = true
		}
	case "anytls":
		s.Protocol = config.AnyTLSProto
		s.AnyTLS = &config.AnyTLS{IdleTimeout: seconds(n.text("idle_session_timeout")), MinIdle: n.whole("min_idle_session")}
		n.skip("idle_session_check_interval")
	case "wireguard":
		s.Protocol = config.WireGuardP
		w := &config.WireGuard{PrivateKey: n.text("private_key"), Addresses: n.list("address", "local_address"), MTU: n.whole("mtu")}
		n.skip("system", "name", "workers", "listen_port")
		peer := func(p *node, address, port string) config.Peer {
			return config.Peer{Address: p.text(address), Port: p.port(port), PublicKey: p.text("public_key", "peer_public_key"),
				PreSharedKey: p.text("pre_shared_key"), AllowedIPs: p.list("allowed_ips"), Reserved: reserved(p.find("reserved")),
				Keepalive: p.whole("persistent_keepalive_interval")}
		}
		for _, p := range n.objects("peers") {
			w.Peers = append(w.Peers, peer(p, "address", "port"))
		}
		if len(w.Peers) == 0 { // the outbound of old versions
			w.Peers = []config.Peer{peer(n, "server", "server_port")}
		}
		s.WireGuard, s.Address, s.Port = w, "", 0
	default:
		if known, e := singboxVPN(n, typ, &s); known {
			return s, e
		}
		if known, e := singboxThird(n, typ, &s); !known {
			return s, fmt.Errorf("%s: %w", typ, errUnsupported)
		} else if err = e; err == nil && typ == "naive" {
			s.UDPOverTCP, err = overTCP(n)
		}
	}
	return
}

// brutal needs a module in the kernel of Linux.
func brutal(n *node) error {
	if n.yes("enabled") {
		return errors.New("TCP Brutal is not in the new engine")
	}
	n.skip("up_mbps", "down_mbps", "up", "down")
	return nil
}

func singboxTLS(n *node) (*config.TLS, error) {
	if n == nil || !n.yes("enabled") {
		return nil, nil
	}
	t := &config.TLS{ServerName: n.text("server_name"), Insecure: n.yes("insecure"), ALPN: n.list("alpn")}
	if u := n.sub("utls"); u != nil && u.yes("enabled") {
		t.Fingerprint = first(u.text("fingerprint"), "chrome")
	}
	if r := n.sub("reality"); r != nil && r.yes("enabled") {
		t.Reality = &config.Reality{Key: r.text("public_key"), ShortID: r.text("short_id")}
	}
	if e := n.sub("ech"); e != nil && e.yes("enabled") {
		t.ECH = &config.ECH{Name: e.text("query_server_name")}
		if e.text("config_path") != "" {
			return nil, errors.New("the keys of ECH in a file are not in the new engine yet")
		}
		if l := e.list("config"); len(l) > 0 {
			block, _ := pem.Decode([]byte(strings.Join(l, "\n") + "\n"))
			if block == nil || block.Type != "ECH CONFIGS" {
				return nil, errors.New("bad keys of ECH")
			}
			t.ECH.Config = base64.StdEncoding.EncodeToString(block.Bytes)
		}
	}
	return t, nil
}

func singboxTransport(n *node) (*config.Transport, error) {
	if n == nil {
		return nil, nil
	}
	t := &config.Transport{Type: n.text("type"), Path: n.text("path")}
	host, headers := n.headers("headers")
	t.Headers, t.Host = headers, host
	if l := n.list("host"); len(l) > 0 {
		t.Host = l[0]
	}
	switch t.Type {
	case "":
		return nil, nil
	case "ws":
		t.EarlyData, t.EarlyDataHeader = n.whole("max_early_data"), n.text("early_data_header_name")
	case "grpc":
		t.ServiceName = n.text("service_name")
		n.skip("idle_timeout", "ping_timeout", "permit_without_stream")
	case "http":
		n.skip("idle_timeout", "ping_timeout")
	case "httpupgrade":
	default:
		return nil, fmt.Errorf("the transport %s is not in the new engine yet", t.Type)
	}
	return t, nil
}

// length reads "10s", "1m30s"; a bare number is seconds.
func length(s string) time.Duration {
	if s == "" {
		return 0
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		return time.Duration(n * float64(time.Second))
	}
	d, _ := time.ParseDuration(s)
	return d
}

func seconds(s string) int { return int(length(s) / time.Second) }

// reserved: three numbers, "1,2,3" or base64.
func reserved(v any) []int {
	var out []int
	switch x := v.(type) {
	case []any:
		for _, b := range x {
			n, _ := strconv.Atoi(plain(b))
			out = append(out, n)
		}
	case string:
		if x == "" {
			return nil
		}
		if strings.Contains(x, ",") {
			for _, s := range strings.Split(x, ",") {
				n, _ := strconv.Atoi(strings.TrimSpace(s))
				out = append(out, n)
			}
			return out
		}
		b, err := config.Base64(x)
		if err != nil {
			return []int{-1} // Build says what is wrong
		}
		for _, c := range b {
			out = append(out, int(c))
		}
	}
	return out
}
