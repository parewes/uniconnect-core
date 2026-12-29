package unicore

import (
	"encoding/json"
	"strings"
	"testing"
)

// What a server goes to: nothing here is dialed.
func TestEngineChoice(t *testing.T) {
	const key = "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=" // 32 bytes
	const pbk = "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE"  // the same for REALITY
	sb := func(typ string, extra obj) obj {
		o := obj{"type": typ, "server": "example.com", "server_port": 443}
		for k, v := range extra {
			o[k] = v
		}
		return o
	}
	xray := func(stream obj, more ...any) obj {
		return obj{"type": "xray", "outbounds": append([]any{obj{"tag": "node", "protocol": "vless", "streamSettings": stream,
			"settings": obj{"vnext": []any{obj{"address": "10.1.1.1", "port": 443, "users": []any{obj{"id": e2eUUID, "encryption": "none"}}}}}}}, more...)}
	}
	clash := func(typ string, extra obj) obj {
		p := obj{"name": "p", "type": typ, "server": "example.com", "port": 443, "udp": true}
		for k, v := range extra {
			p[k] = v
		}
		return obj{"type": "clash", "proxy": p}
	}
	tls := func(extra obj) obj {
		o := obj{"enabled": true, "server_name": "example.com"}
		for k, v := range extra {
			o[k] = v
		}
		return o
	}
	utls := func(name string) obj { return obj{"enabled": true, "fingerprint": name} }
	reality := obj{"serverName": "s", "publicKey": pbk, "shortId": "ab", "fingerprint": "chrome"}
	wg := obj{"ip": "10.8.0.2", "private-key": key, "public-key": key, "allowed-ips": []string{"0.0.0.0/0"}}
	with := func(a obj, k string, v any) obj {
		o := obj{k: v}
		for k, v := range a {
			o[k] = v
		}
		return o
	}
	for _, c := range []struct {
		name string
		out  obj
		why  string // empty: the new engine
	}{
		{"vless reality vision", sb("vless", obj{"uuid": e2eUUID, "flow": "xtls-rprx-vision", "packet_encoding": "xudp",
			"tls": tls(obj{"utls": utls("firefox"), "reality": obj{"enabled": true, "public_key": pbk, "short_id": "ab"}})}), ""},
		{"trojan ws", sb("trojan", obj{"password": "p", "tls": tls(nil), "transport": obj{"type": "ws", "path": "/ws", "headers": obj{"Host": "cdn"}}}), ""},
		{"through unblock", sb("trojan", obj{"password": "p", "tls": tls(nil), "detour": "unblock"}), ""},
		{"options of the dialer", sb("vless", obj{"uuid": e2eUUID, "connect_timeout": "5s", "tcp_fast_open": true, "bind_interface": "eth0", "network": "tcp"}), ""},
		{"hysteria2", sb("hysteria2", obj{"password": "p", "server_ports": []string{"20000:30000"}, "hop_interval": "10s", "up_mbps": 50, "tls": tls(nil)}), ""},
		{"tuic", sb("tuic", obj{"uuid": e2eUUID, "password": "p", "zero_rtt_handshake": true, "heartbeat": "5s", "tls": tls(obj{"alpn": []string{"h3"}})}), ""},
		{"xhttp with everything", xray(obj{"network": "xhttp", "security": "reality", "realitySettings": reality, "xhttpSettings": obj{"path": "/p", "mode": "auto",
			"extra": obj{"xPaddingBytes": "100-1000", "noGRPCHeader": false, "scMaxEachPostBytes": 1000000, "scMinPostsIntervalMs": 30,
				"xmux":             obj{"maxConcurrency": "16-32", "maxConnections": 0, "cMaxReuseTimes": 0, "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000", "hKeepAlivePeriod": 0},
				"downloadSettings": obj{"address": "cdn.example.com", "port": 443, "network": "xhttp", "security": "tls", "tlsSettings": obj{"serverName": "c"}, "xhttpSettings": obj{"path": "/p"}}}}}), ""},
		{"xray with its service outbounds", xray(nil, obj{"tag": "direct", "protocol": "freedom"}), ""},
		{"ech", sb("trojan", obj{"password": "p", "tls": tls(obj{"ech": obj{"enabled": true}, "utls": utls("chrome")})}), ""},
		{"ech with a rare fingerprint", sb("trojan", obj{"password": "p", "tls": tls(obj{"ech": obj{"enabled": true}, "utls": utls("safari")})}), "ECH with the fingerprint"},
		{"clash vmess ws", clash("vmess", obj{"uuid": e2eUUID, "alterId": 0, "cipher": "auto", "network": "ws", "ws-opts": obj{"path": "/ws"}}), ""},
		{"amneziawg", clash("wireguard", with(wg, "amnezia-wg-option", obj{"jc": 4, "jmin": 40, "jmax": 70, "s1": 15, "s2": 20, "h1": 5, "h2": 6, "h3": 7, "h4": 8})), ""},

		{"multiplexing", sb("vless", obj{"uuid": e2eUUID, "multiplex": obj{"enabled": true}}), ""},
		{"tcp brutal", sb("vless", obj{"uuid": e2eUUID, "multiplex": obj{"enabled": true, "brutal": obj{"enabled": true, "up_mbps": 50, "down_mbps": 50}}}), "Brutal"},
		{"smux of clash", clash("trojan", obj{"password": "p", "smux": obj{"enabled": true, "protocol": "smux", "only-tcp": true}}), ""},
		{"smux of clash over hysteria2", clash("hysteria2", obj{"password": "p", "smux": obj{"enabled": true}}), "with multiplexing"},
		{"tcp with a header", xray(obj{"network": "tcp", "tcpSettings": obj{"header": obj{"type": "http", "request": obj{"path": []string{"/"}, "headers": obj{"Host": []string{"a", "b"}}}}}}), ""},
		{"udp over tcp", sb("shadowsocks", obj{"method": "aes-128-gcm", "password": "p", "udp_over_tcp": obj{"enabled": true}}), ""},
		{"udp over tcp, version 1", sb("shadowsocks", obj{"method": "aes-128-gcm", "password": "p", "udp_over_tcp": obj{"enabled": true, "version": 1}}), "version 1"},
		{"old cipher", sb("shadowsocks", obj{"method": "aes-256-cfb", "password": "p"}), "aes-256-cfb"},
		{"plugin", sb("shadowsocks", obj{"method": "aes-128-gcm", "password": "p", "plugin": "obfs-local", "plugin_opts": "obfs=tls;obfs-host=example.com"}), ""},
		{"plugin of clash", clash("ss", obj{"cipher": "aes-128-gcm", "password": "p", "plugin": "shadow-tls", "plugin-opts": obj{"host": "example.com", "password": "p", "version": 3}}), ""},
		{"gost relay", clash("gost-relay", obj{"username": "u", "password": "p", "tls": true, "mux": true}), ""},
		{"gost relay to one place", clash("gost-relay", obj{"forward": true}), "fixed place"},
		{"rare plugin", clash("ss", obj{"cipher": "aes-128-gcm", "password": "p", "plugin": "kcptun", "plugin-opts": obj{"key": "p"}}), "kcptun"},
		{"ssh", sb("ssh", obj{"user": "u", "password": "p"}), ""},
		{"ssh with other ciphers", sb("ssh", obj{"user": "u", "password": "p", "cipher": []string{"aes128-ctr"}}), "cipher"},
		{"hysteria", sb("hysteria", obj{"auth_str": "p", "up_mbps": 50, "down_mbps": 50, "tls": tls(nil)}), ""},
		{"snell with a user key", sb("snell", obj{"version": 4, "psk": "p", "userkey": "k"}), "userkey"},
		{"sudoku inside of http", clash("sudoku", obj{"key": "k", "http-mask-mode": "stream"}), "inside of HTTP"},
		{"socks4", sb("socks", obj{"version": "4"}), "SOCKS4"},
		{"packetaddr", sb("vless", obj{"uuid": e2eUUID, "packet_encoding": "packetaddr"}), "packetaddr"},
		{"alter id", sb("vmess", obj{"uuid": e2eUUID, "alter_id": 4}), "alter_id"},
		{"fragmentation", sb("trojan", obj{"password": "p", "tls": tls(obj{"record_fragment": true})}), "record_fragment"},
		{"tls version", sb("trojan", obj{"password": "p", "tls": tls(obj{"min_version": "1.3"})}), "min_version"},
		{"rare fingerprint", sb("trojan", obj{"password": "p", "tls": tls(obj{"utls": utls("randomized")})}), "randomized"},
		{"early data in the path", sb("vmess", obj{"uuid": e2eUUID, "transport": obj{"type": "ws", "path": "/", "max_early_data": 2048}}), "early data"},
		{"http without tls", sb("vless", obj{"uuid": e2eUUID, "transport": obj{"type": "http", "path": "/"}}), "without TLS"},
		{"kcp", xray(obj{"network": "kcp", "finalmask": obj{"udp": []any{obj{"type": "mkcp-legacy", "settings": obj{"value": "p"}}}}}), ""},
		{"kcp with a seed that Xray ignores", xray(obj{"network": "kcp", "kcpSettings": obj{"seed": "p"}}), "finalmask"},
		{"another mask", xray(obj{"network": "raw", "finalmask": obj{"tcp": []any{obj{"type": "fragment", "settings": obj{"packets": "tlshello", "length": "100-200", "interval": "10-20"}}}}}), "finalmask"},
		{"xhttp over http/3", xray(obj{"network": "xhttp", "security": "tls", "tlsSettings": obj{"serverName": "s", "alpn": []string{"h3"}}, "xhttpSettings": obj{"path": "/p"}}), ""},
		{"xhttp obfuscation", xray(obj{"network": "xhttp", "xhttpSettings": obj{"path": "/p", "extra": obj{"xPaddingObfsMode": true}}}), ""},
		{"ml-dsa", xray(obj{"network": "raw", "security": "reality", "realitySettings": with(reality, "mldsa65Verify", strings.Repeat("A", 2603))}), "ML-DSA-65"},
		{"several xray servers", xray(nil, obj{"tag": "b", "protocol": "socks", "settings": obj{"address": "example.com", "port": 1080}}), ""},
		{"balancer", with(xray(nil), "balancer", obj{"selector": []string{"node"}}), ""},
		{"balancer that nobody measures for", with(xray(nil), "balancer", obj{"selector": []string{"node"}, "strategy": obj{"type": "leastPing"}, "fallbackTag": "direct"}), "fallback"},
		{"balancer with costs", with(with(xray(nil), "balancer", obj{"selector": []string{"node"}, "strategy": obj{"type": "leastLoad", "settings": obj{"costs": []any{obj{"match": "node", "value": 2}}}}}), "burstObservatory", obj{"subjectSelector": []string{"node"}, "pingConfig": obj{"interval": "1m"}}), "costs"},
		{"chain of xray", obj{"type": "xray", "outbounds": []any{obj{"tag": "a", "protocol": "trojan", "settings": obj{"address": "example.com", "port": 443, "password": "p"}, "streamSettings": obj{"security": "tls", "sockopt": obj{"dialerProxy": "b"}}}, obj{"tag": "b", "protocol": "socks", "settings": obj{"address": "example.com", "port": 1080}}}}, ""},
		{"snell", clash("snell", obj{"psk": "p", "version": 3}), ""},
		{"uot of clash", clash("ss", obj{"cipher": "aes-128-gcm", "password": "p", "udp-over-tcp": true}), "version 1"},
		{"several wireguard servers", clash("wireguard", obj{"ip": "10.8.0.2", "private-key": key, "peers": []any{
			obj{"server": "1.1.1.1", "port": 1, "public-key": key, "allowed-ips": []string{"10.0.0.0/8"}},
			obj{"server": "1.1.1.2", "port": 1, "public-key": key, "allowed-ips": []string{"0.0.0.0/0"}}}}), "several servers"},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.out["tag"] = "s"
			raw, _ := json.Marshal(obj{"outbounds": []any{c.out, obj{"type": "unblock", "tag": "unblock", "profile": "sni-rec"}, obj{"type": "direct", "tag": "direct"}}})
			for _, old := range []bool{false, true} {
				inst, err := New(Options{Config: raw, Memory: MemoryOptions{Keep: true}, OldEngines: old})
				if err != nil {
					t.Fatal(err)
				}
				list := inst.Engines()
				_ = inst.Close()
				if len(list) != 2 || list[0].Tag != "s" || list[0].Type != c.out["type"] {
					t.Fatalf("%+v", list)
				}
				s := list[0]
				switch {
				case old:
					if s.Engine == "uniconnect" || !strings.Contains(s.Why, "switched off") {
						t.Errorf("with the new engine switched off: %+v", s)
					}
				case c.why == "":
					if s.Engine != "uniconnect" || s.Why != "" {
						t.Errorf("must run on the new engine: %+v", s)
					}
				case s.Engine == "uniconnect" || !strings.Contains(s.Why, c.why):
					t.Errorf("must stay on the old engine because of %q: %+v", c.why, s)
				}
			}
		})
	}
}

// Xray refuses VLESS that anybody on the way could read. The new engine must not be a way around that.
func TestNoOpenVLESS(t *testing.T) {
	for _, address := range []string{"example.com", "8.8.8.8"} {
		raw, _ := json.Marshal(obj{"outbounds": []any{obj{"type": "xray", "tag": "s", "outbounds": []any{obj{"protocol": "vless",
			"settings": obj{"address": address, "port": 443, "id": e2eUUID, "encryption": "none"}}}}}})
		if err := Check(raw); err == nil {
			t.Errorf("%s: accepted", address)
		}
	}
}
