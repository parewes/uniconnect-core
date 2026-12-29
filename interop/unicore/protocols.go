package unicore

// Protocol is one client protocol the core can speak, and how to write it in a config.
type Protocol struct {
	Name   string `json:"name"`
	Engine string `json:"engine"` // sing-box | xray | mihomo | uniconnect
	Type   string `json:"type"`   // outbound/endpoint "type" in the config
	Note   string `json:"note,omitempty"`
}

// Protocols lists every client protocol in this build. The same protocol is often available in more
// than one engine (VLESS in all three): the app picks the engine by what the subscription needs
// (XHTTP → Xray, AmneziaWG → mihomo, everything else → sing-box, which is the lightest).
//
// This says how to write a protocol, not what runs it: most servers of these types run on the engine of our own, see
// Instance.Engines.
func Protocols() []Protocol {
	sb := func(name, typ, note string) Protocol { return Protocol{name, "sing-box", typ, note} }
	x := func(name, note string) Protocol { return Protocol{name, "xray", "xray", note} }
	m := func(name, clashType, note string) Protocol {
		if note == "" {
			note = "proxy.type: " + clashType
		} else {
			note = "proxy.type: " + clashType + "; " + note
		}
		return Protocol{name, "mihomo", "clash", note}
	}
	list := []Protocol{
		sb("VLESS (+REALITY, Vision, TLS, WS, gRPC, HTTPUpgrade, HTTP/2, QUIC)", "vless", ""),
		sb("VMess", "vmess", ""),
		sb("Trojan", "trojan", ""),
		sb("Shadowsocks (AEAD, 2022, UoT)", "shadowsocks", ""),
		sb("ShadowTLS v1/v2/v3", "shadowtls", "as detour of Shadowsocks"),
		sb("AnyTLS", "anytls", ""),
		sb("Snell v4/v6", "snell", ""),
		sb("SOCKS4/4a/5", "socks", ""),
		sb("HTTP/HTTPS proxy", "http", ""),
		sb("SSH", "ssh", ""),
		sb("Tor", "tor", "needs tor executable (executable_path)"),
		sb("Selector / URLTest groups", "selector, urltest", ""),
	}
	if featureQuic {
		list = append(list,
			sb("Hysteria v1", "hysteria", ""),
			sb("Hysteria 2 (+Salamander, port hopping)", "hysteria2", ""),
			sb("TUIC v5", "tuic", ""),
		)
	}
	if featureWireguard {
		list = append(list, sb("WireGuard (+WARP reserved bytes)", "wireguard", "endpoint"))
	}
	if featureOpenVPN {
		list = append(list, sb("OpenVPN (TLS, static key, tls-auth/tls-crypt)", "openvpn-client", "endpoint"))
	}
	if featureOpenConnect {
		list = append(list, sb("OpenConnect / Cisco AnyConnect (ocserv)", "openconnect", "endpoint"))
	}
	if featureNaive {
		list = append(list, sb("NaiveProxy (Chromium network stack)", "naive", "libcronet is embedded and unpacked on first use"))
	} else {
		list = append(list, Protocol{"NaiveProxy (HTTP/2, HTTP/3)", "uniconnect", "naive", "the client of our own engine: not with --old-engines"})
	}
	list = append(list,
		x("VLESS (+XHTTP, REALITY, Vision, VLESS Encryption/ML-KEM)", ""),
		x("VMess", ""),
		x("Trojan", ""),
		x("Shadowsocks / Shadowsocks 2022", ""),
		x("SOCKS, HTTP", ""),
		x("WireGuard", ""),
		x("Hysteria 2 (Xray implementation)", ""),
		x("MASQUE", ""),
		x("Transports: TCP, mKCP, WebSocket, gRPC, HTTPUpgrade, XHTTP/SplitHTTP, XDRIVE", ""),
		x("Balancers + observatory from JSON subscriptions (3x-ui, Remnawave, Marzban)", ""),

		m("Shadowsocks (+obfs, v2ray-plugin, gost-plugin, shadow-tls, restls, kcptun, jls)", "ss", ""),
		m("ShadowsocksR", "ssr", ""),
		m("VMess", "vmess", ""),
		m("VLESS (+REALITY, Vision)", "vless", ""),
		m("Trojan", "trojan", ""),
		m("Snell v1–v6", "snell", ""),
		m("Hysteria v1", "hysteria", ""),
		m("Hysteria 2", "hysteria2", ""),
		m("TUIC v4/v5", "tuic", ""),
		m("WireGuard / AmneziaWG 1.x/2.0", "wireguard", "amnezia-wg-option"),
		m("SSH", "ssh", ""),
		m("Mieru", "mieru", ""),
		m("AnyTLS", "anytls", ""),
		m("Sudoku", "sudoku", ""),
		m("MASQUE (WARP over HTTP/3)", "masque", ""),
		m("TrustTunnel (AdGuard)", "trusttunnel", ""),
		m("ShadowQUIC", "shadowquic", ""),
		m("OpenVPN", "openvpn", ""),
		m("Tailscale", "tailscale", ""),
		m("ZeroTier", "zerotier", ""),
		m("EasyTier", "easytier", ""),
		m("gost relay", "gost-relay", ""),
		m("SOCKS5, HTTP", "socks5, http", ""),

		Protocol{"dnstt (DNS tunnel over DoH / DoT / UDP)", "uniconnect", "dnstt", "transport: use as detour of socks/ss/ssh outbound"},
		Protocol{"Unblock (reshapes the first packets of a TCP connection to the server)", "uniconnect", "unblock", "transport: use as detour of a server outbound"},
		Protocol{"Balance (all members carry traffic together; a dead member drops out)", "uniconnect", "balance", "group: like urltest, but every live member is used"},
		Protocol{"Live reload (new rules, servers and DNS without stopping the TUN)", "uniconnect", "reload", "run --stop-on-stdin-close: \"reload <id> <path>\" or \"renew <id> <path>\" on stdin"},
	)
	return list
}
