package native

import "slices"

// Protocol is what the core can speak. The list is the only one: the program shows it, the documents are made from it.
type Protocol struct {
	Type string `json:"type"` // as in a config
	Name string `json:"name"`
	Kind string `json:"kind"` // protocol, transport, multiplexer, group, feature

	Lite     bool `json:"lite"`
	Adaptive bool `json:"adaptive"`
	Full     bool `json:"full"`
	Here     bool `json:"here"` // in this build

	UDP string `json:"udp,omitempty"` // yes, no, over-tcp
	// Status: tested (against a server of somebody else, see docs/STATUS.md), written (nobody has tried it against a real server
	// yet), partial, no.
	Status string `json:"status"`
	With   string `json:"with,omitempty"` // whose server it has been tested with
	Note   string `json:"note,omitempty"` // what is not there, or why
}

const (
	inAll  = 7
	inMost = 6 // Lite Adaptive and Full
	inFull = 4
	inNone = 0
)

func entry(kind, typ, name string, where int, udp, status, with, note string) Protocol {
	p := Protocol{Type: typ, Name: name, Kind: kind, Lite: where&1 != 0, Adaptive: where&2 != 0, Full: where&4 != 0, UDP: udp, Status: status, With: with, Note: note}
	switch ProfileName {
	case "Lite":
		p.Here = p.Lite
	case "Full":
		p.Here = p.Full
	default:
		p.Here = p.Adaptive
	}
	return p
}

var registry = []Protocol{
	entry("protocol", "vless", "VLESS: Vision, REALITY, TLS, XUDP, Encryption (X25519, ML-KEM-768)", inAll, "yes", "tested", "Xray, sing-box", "ML-DSA-65 in REALITY is written but not tested; no reverse connections"),
	entry("protocol", "vmess", "VMess with the AEAD header", inAll, "yes", "tested", "Xray, sing-box", "alterId above 0 was given up by servers"),
	entry("protocol", "trojan", "Trojan", inAll, "yes", "tested", "Xray, sing-box", ""),
	entry("protocol", "shadowsocks", "Shadowsocks AEAD and 2022, keys of users, UDP over TCP", inAll, "yes", "tested", "Xray, sing-box", ""),
	entry("protocol", "hysteria2", "Hysteria 2: Salamander, Gecko, port hopping", inAll, "yes", "tested", "sing-box", "no Realm"),
	entry("protocol", "tuic", "TUIC v5", inAll, "yes", "tested", "sing-box", "no v4"),
	entry("protocol", "wireguard", "WireGuard, reserved bytes for WARP", inAll, "yes", "tested", "wireguard-go", ""),
	entry("protocol", "amneziawg", "AmneziaWG 1.x, 2.0, 3", inAll, "yes", "tested", "amneziawg-go", "in a config: wireguard with \"amnezia\"; not tried with a server of Amnezia"),
	entry("protocol", "anytls", "AnyTLS", inAll, "over-tcp", "tested", "sing-box", ""),
	entry("protocol", "naive", "NaiveProxy over HTTP/2 and HTTP/3", inAll, "over-tcp", "tested", "Caddy of its author", "HTTP/2 is of Go, not of Chrome"),
	entry("protocol", "trusttunnel", "TrustTunnel over HTTP/2 and HTTP/3", inAll, "yes", "tested", "TrustTunnel", ""),
	entry("protocol", "ssh", "SSH", inAll, "no", "tested", "golang.org/x/crypto/ssh", "SSH has no UDP"),
	entry("protocol", "socks", "SOCKS5", inAll, "yes", "tested", "sing-box", "no SOCKS4"),
	entry("protocol", "http", "HTTP and HTTPS CONNECT", inAll, "no", "tested", "sing-box", ""),

	entry("protocol", "hysteria", "Hysteria 1", inFull, "yes", "tested", "Hysteria 1.3.5", "no faketcp"),
	entry("protocol", "snell", "Snell 1–6", inFull, "yes", "tested", "sing-box, mihomo", ""),
	entry("protocol", "ssr", "ShadowsocksR", inFull, "no", "tested", "ShadowsocksR", "old and weak; no auth_chain_c–f"),
	entry("protocol", "mieru", "Mieru", inFull, "yes", "tested", "mihomo", ""),
	entry("protocol", "sudoku", "Sudoku", inFull, "no", "tested", "Sudoku, mihomo", "not inside of an HTTP tunnel"),
	entry("protocol", "gost-relay", "gost relay", inFull, "yes", "tested", "gost 3", ""),
	entry("protocol", "openvpn", "OpenVPN over UDP and TCP", inFull, "yes", "tested", "OpenVPN", "tls-auth, tls-crypt, tls-crypt-v2; compression is refused, there is no tap"),
	entry("protocol", "openconnect", "OpenConnect, Cisco AnyConnect", inFull, "yes", "tested", "ocserv", "in TLS, without DTLS; no login in a browser"),
	entry("protocol", "ikev2", "IKEv2/IPsec", inFull, "yes", "tested", "strongSwan", "a shared key, EAP-MSCHAPv2 or a certificate; always in UDP; no 3DES, no groups of 1024 bits"),
	entry("protocol", "l2tp", "L2TP/IPsec", inFull, "yes", "tested", "strongSwan and xl2tpd", "IKEv1 with a shared key, only IPv4; no 3DES, no groups of 1024 bits"),
	entry("protocol", "dnstt", "DNS tunnel (dnstt) over DoH, DoT or UDP", inMost, "no", "tested", "dnstt-server", "only a way to a server, and a slow one; off unless a config asks for it"),
	entry("protocol", "masque", "MASQUE", inNone, "", "no", "", "not written"),
	entry("protocol", "shadowquic", "ShadowQUIC", inNone, "", "no", "", "not written"),
	entry("protocol", "pptp", "PPTP", inNone, "", "no", "", "historical: MS-CHAPv2 and MPPE are broken, it is left out on purpose"),

	entry("transport", "tcp", "TCP, with TLS, REALITY or without", inAll, "", "tested", "Xray, sing-box", ""),
	entry("transport", "http-header", "TCP with an HTTP header", inAll, "", "tested", "Xray", ""),
	entry("transport", "ws", "WebSocket, early data", inAll, "", "tested", "Xray, sing-box", ""),
	entry("transport", "httpupgrade", "HTTPUpgrade", inAll, "", "tested", "Xray, sing-box", ""),
	entry("transport", "grpc", "gRPC", inAll, "", "tested", "Xray, sing-box", ""),
	entry("transport", "http", "HTTP/2", inAll, "", "tested", "Xray, sing-box", ""),
	entry("transport", "xhttp", "XHTTP: packet-up, stream-up, stream-one, XMUX, HTTP/3", inAll, "", "tested", "Xray", ""),
	entry("transport", "mkcp", "mKCP with all headers", inAll, "", "tested", "Xray", ""),
	entry("transport", "shadowtls", "ShadowTLS 1–3", inAll, "", "tested", "sing-box, mihomo", ""),
	entry("transport", "obfs-http", "simple-obfs: http, tls", inAll, "", "tested", "mihomo", ""),
	entry("transport", "v2ray-plugin", "v2ray-plugin, gost-plugin", inAll, "", "tested", "v2ray-plugin, gost", "not over QUIC"),
	entry("transport", "restls", "restls", inFull, "", "tested", "mihomo", ""),
	entry("transport", "ech", "Encrypted Client Hello", inAll, "", "tested", "Xray, sing-box", ""),
	entry("transport", "unblock", "The first packets to a server in pieces", inAll, "", "tested", "a filter in the tests", ""),
	entry("transport", "kcptun", "kcptun", inNone, "", "no", "", "not written"),

	entry("multiplexer", "h2mux", "h2mux, smux, yamux", inAll, "", "tested", "sing-box", "no TCP Brutal: it needs a module of the kernel"),
	entry("multiplexer", "cool", "mux.cool", inAll, "", "tested", "Xray", "for VLESS"),

	entry("group", "selector", "One server that the owner chooses", inAll, "", "tested", "", ""),
	entry("group", "urltest", "The fastest server", inAll, "", "tested", "", ""),
	entry("group", "balance", "All servers together, a dead one drops out", inAll, "", "tested", "", ""),
	entry("group", "round-robin", "All servers, one after another", inAll, "", "tested", "", ""),
	entry("group", "least-load", "The balancers of Xray", inAll, "", "tested", "", "without costs"),

	entry("feature", "reload", "Another config without stopping the tunnel", inAll, "", "tested", "", "a change of the tunnel itself needs a new start"),
	entry("feature", "remote-dns", "Servers find the names of sites themselves", inAll, "", "written", "", "TCP; packets go to an address that our DNS has found through the server"),
	entry("feature", "measure", "Delays, each with what it is", inAll, "", "written", "", ""),
	entry("feature", "adaptive", "Services that open without a server", inMost, "", "tested", "a filter in the tests", "not tried where sites are really blocked"),
}

// Protocols lists what this build can do; all: what the other profiles have too, and what nobody has.
func Protocols(all bool) []Protocol {
	if all {
		return slices.Clone(registry)
	}
	return slices.DeleteFunc(slices.Clone(registry), func(p Protocol) bool { return !p.Here })
}
