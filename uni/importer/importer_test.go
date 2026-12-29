package importer

import (
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/config"
	"github.com/parewes/uniconnect-core/v2/uni/group"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
)

const (
	id  = "b831381d-6324-4d53-ad4f-8cda48b30811"
	key = "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=" // 32 bytes
	pbk = "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE"
)

func find(t *testing.T, r *Result, id string) config.Server {
	t.Helper()
	for _, s := range r.Servers {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("no server %q in %+v, warnings %q", id, r.Servers, r.Warnings)
	return config.Server{}
}

// builds checks that the engine takes every imported server.
func builds(t *testing.T, r *Result) {
	t.Helper()
	set, err := config.NewSet(r.Servers, config.Env{})
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	for _, s := range r.Servers {
		var elsewhere *uni.NotHereError // only in the full profile
		if _, err := set.Outbound(s.ID); err != nil && !errors.As(err, &elsewhere) {
			t.Errorf("%s: %v", s.ID, err)
		}
	}
}

func warned(r *Result, part string) bool {
	return strings.Contains(strings.Join(r.Warnings, "\n"), part)
}

// The config is what UniConnect 2.1 writes.
func TestCore(t *testing.T) {
	r, err := Core([]byte(`{
	  "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 10808}],
	  "endpoints": [{"type": "wireguard", "tag": "wg", "address": ["10.0.0.2/32"], "private_key": "` + key + `", "mtu": 1280, "domain_resolver": "dns-local",
	    "peers": [{"address": "wg.example.com", "port": 51820, "public_key": "` + key + `", "allowed_ips": ["0.0.0.0/0", "::/0"], "reserved": [1, 2, 3], "persistent_keepalive_interval": 25}]}],
	  "outbounds": [
	    {"type": "vless", "tag": "nl", "server": "nl.example.com", "server_port": 443, "uuid": "` + id + `", "flow": "xtls-rprx-vision", "packet_encoding": "xudp", "transport": null,
	     "tls": {"enabled": true, "server_name": "www.example.com", "utls": {"enabled": true, "fingerprint": "firefox"}, "reality": {"enabled": true, "public_key": "` + pbk + `", "short_id": "ab"}}},
	    {"type": "trojan", "tag": "tr", "server": "1.2.3.4", "server_port": 443, "password": "p", "detour": "tr-ub", "tls": {"enabled": true},
	     "transport": {"type": "ws", "path": "/ws", "headers": {"Host": "cdn.example.com", "X": "y"}}},
	    {"type": "unblock", "tag": "tr-ub", "profile": "sni-rec"},
	    {"type": "vmess", "tag": "vm", "server": "1.2.3.4", "server_port": 80, "uuid": "` + id + `", "security": "auto", "alter_id": 0, "detour": "nl", "some_new_option": 5},
	    {"type": "hysteria2", "tag": "hy", "server": "1.2.3.4", "server_port": 443, "server_ports": ["20000:30000"], "password": "p", "up_mbps": 80, "obfs": {"type": "salamander", "password": "o"}, "tls": {"enabled": true, "server_name": "h", "insecure": true}},
	    {"type": "tuic", "tag": "tu", "server": "1.2.3.4", "server_port": 443, "uuid": "` + id + `", "password": "p", "congestion_control": "bbr", "udp_relay_mode": "quic", "heartbeat": "5s", "tls": {"enabled": true, "alpn": ["h3"]}},
	    {"type": "anytls", "tag": "any", "server": "1.2.3.4", "server_port": 443, "password": "p", "tls": {"enabled": true}},
	    {"type": "shadowtls", "tag": "stls", "server": "1.2.3.4", "server_port": 443, "version": 3, "password": "p", "tls": {"enabled": true, "server_name": "s"}},
	    {"type": "tor", "tag": "onion"},
	    {"type": "xray", "tag": "xh", "outbounds": [{"tag": "node", "protocol": "vless", "settings": {"vnext": [{"address": "x.example.com", "port": 443, "users": [{"id": "` + id + `", "encryption": "none", "flow": null}]}]},
	     "streamSettings": {"network": "xhttp", "security": "reality", "realitySettings": {"serverName": "s", "publicKey": "` + pbk + `", "shortId": "", "fingerprint": "chrome"},
	      "xhttpSettings": {"path": "/p", "mode": "auto", "extra": {"xPaddingBytes": "100-200", "headers": {"A": "b"}}}}}]},
	    {"type": "clash", "tag": "awg", "proxy": {"name": "awg", "type": "wireguard", "server": "1.2.3.4", "port": 51820, "ip": "10.8.0.2", "ipv6": null, "private-key": "` + key + `", "public-key": "` + key + `",
	     "allowed-ips": ["0.0.0.0/0"], "mtu": 1280, "udp": true, "persistent-keepalive": 25, "amnezia-wg-option": {"jc": 4, "jmin": 40, "jmax": 70, "s1": 15, "s2": 20, "h1": "5-10", "h2": 200}}},
	    {"type": "selector", "tag": "proxy", "outbounds": ["nl", "tr"], "default": "nl", "interrupt_exist_connections": true},
	    {"type": "balance", "tag": "all", "outbounds": ["nl", "tr"], "url": "http://u", "interval": "1m", "idle_timeout": "30m"},
	    {"type": "direct", "tag": "direct"}
	  ]}`))
	if err != nil {
		t.Fatal(err)
	}
	builds(t, r)
	if s := find(t, r, "nl"); s.Flow != "xtls-rprx-vision" || s.TLS.Fingerprint != "firefox" || s.TLS.Reality == nil || s.TLS.Reality.ShortID != "ab" || s.PlainUDP {
		t.Errorf("nl: %+v", s)
	}
	if s := find(t, r, "tr"); s.Via != "" || string(s.Unblock) != `{"profile":"sni-rec"}` || s.Transport.Host != "cdn.example.com" || !reflect.DeepEqual(s.Transport.Headers, map[string]string{"X": "y"}) {
		t.Errorf("tr: %+v %s", s, s.Unblock)
	}
	if s := find(t, r, "stls"); s.Protocol != config.Pipe || s.Transport.Type != "shadowtls" || s.Transport.Version != 3 || s.Transport.Password != "p" {
		t.Errorf("stls: %+v %+v", s, s.Transport)
	}
	if s := find(t, r, "vm"); s.Via != "nl" || s.Transport != nil || s.TLS != nil {
		t.Errorf("vm: %+v", s)
	}
	if s := find(t, r, "hy"); s.Hysteria2.Up != 10_000_000 || s.Hysteria2.Obfs != "salamander" || !s.TLS.Insecure {
		t.Errorf("hy: %+v", s.Hysteria2)
	}
	if s := find(t, r, "tu"); !s.TUIC.UDPStreams || s.TUIC.Heartbeat != 5000 {
		t.Errorf("tu: %+v", s.TUIC)
	}
	if s := find(t, r, "xh"); s.Address != "x.example.com" || s.UUID != id || s.Transport.XHTTP.XPaddingBytes != (stream.Range{From: 100, To: 200}) || s.Transport.Headers["A"] != "b" {
		t.Errorf("xh: %+v %+v", s, s.Transport)
	}
	if s := find(t, r, "awg"); s.WireGuard.Amnezia.H1 != "5-10" || s.WireGuard.Amnezia.H2 != "200" || s.WireGuard.Peers[0].Keepalive != 25 {
		t.Errorf("awg: %+v", s.WireGuard)
	}
	if s := find(t, r, "wg"); !reflect.DeepEqual(s.WireGuard.Peers[0].Reserved, []int{1, 2, 3}) {
		t.Errorf("wg: %+v", s.WireGuard)
	}
	if len(r.Groups) != 2 || r.Groups[0].Type != "select" || r.Groups[0].Default != "nl" || r.Groups[1].Type != "balance" {
		t.Errorf("groups: %+v", r.Groups)
	}
	if !warned(r, "vm.some_new_option") || !warned(r, "onion: tor") || len(r.Warnings) != 2 {
		t.Errorf("warnings: %q", r.Warnings)
	}
}

func TestXray(t *testing.T) {
	r, err := Xray([]byte(`{
	  "log": {"loglevel": "warning"},
	  "outbounds": [
	    {"tag": "p-1", "protocol": "trojan", "settings": {"servers": [{"address": "1.1.1.1", "port": 443, "password": "p"}]},
	     "streamSettings": {"network": "grpc", "security": "tls", "tlsSettings": {"serverName": "a", "allowInsecure": true}, "grpcSettings": {"serviceName": "g"}, "sockopt": {"dialerProxy": "hop"}}},
	    {"tag": "p-2", "protocol": "vless", "settings": {"address": "2.2.2.2", "port": 443, "id": "`+id+`", "encryption": "none", "multiplex": {"concurrency": 8}}, "proxySettings": {"tag": "hop"},
	     "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {"serverName": "b", "pinnedPeerCertSha256": "`+strings.Repeat("ab", 32)+`"}}},
	    {"tag": "hop", "protocol": "socks", "settings": {"servers": [{"address": "3.3.3.3", "port": 1080, "users": [{"user": "u", "pass": "w"}]}]}},
	    {"tag": "p-3", "protocol": "vless", "settings": {"address": "4.4.4.4", "port": 443, "id": "`+id+`"}, "streamSettings": {"network": "xdrive"}},
	    {"tag": "direct", "protocol": "freedom"}
	  ],
	  "routing": {"balancers": [{"tag": "auto", "selector": ["p-"], "strategy": {"type": "leastPing"}, "fallbackTag": "p-2"}]},
	  "observatory": {"subjectSelector": ["p-"], "probeUrl": "http://u", "probeInterval": "1m"}
	}`), "sub")
	if err != nil {
		t.Fatal(err)
	}
	builds(t, r)
	if s := find(t, r, "sub/p-1"); s.Via != "sub/hop" || s.Transport.ServiceName != "g" || !s.TLS.Insecure || s.Password != "p" {
		t.Errorf("p-1: %+v", s)
	}
	if s := find(t, r, "sub/p-2"); s.Via != "sub/hop" || len(s.TLS.Pins) != 1 {
		t.Errorf("p-2: %+v", s)
	}
	if s := find(t, r, "sub/hop"); s.Username != "u" || s.Password != "w" {
		t.Errorf("hop: %+v", s)
	}
	want := config.Group{ID: "sub", Type: "urltest", Members: []string{"sub/p-1", "sub/p-2"}, Default: "sub/p-2", URL: "http://u", Interval: "1m",
		Probe: &group.Probe{URL: "http://u", Interval: time.Minute}}
	if len(r.Groups) != 1 || !reflect.DeepEqual(r.Groups[0], want) {
		t.Errorf("groups: %+v", r.Groups)
	}
	if s := find(t, r, "sub/p-2"); s.Multiplex == nil || s.Multiplex.Protocol != config.Cool || s.Multiplex.Concurrency != 8 {
		t.Errorf("p-2: %+v", s.Multiplex)
	}
	if !warned(r, "sub/p-3") {
		t.Errorf("warnings: %q", r.Warnings)
	}
}

func TestClash(t *testing.T) {
	r, err := ClashJSON([]byte(`{"proxies": [
	  {"name": "a", "type": "vless", "server": "h", "port": 443, "uuid": "` + id + `", "udp": true, "tls": true, "servername": "s", "client-fingerprint": "chrome", "network": "xhttp",
	   "xhttp-opts": {"path": "/x", "mode": "packet-up", "x-padding-bytes": "10-20", "reuse-settings": {"max-connections": "2"}}},
	  {"name": "b", "type": "hysteria2", "server": "h", "port": 443, "password": "p", "up": "30 Mbps", "down": "10 MBps", "ports": "1000-2000,3000", "hop-interval": "10-20", "sni": "s", "skip-cert-verify": true},
	  {"name": "c", "type": "tuic", "server": "h", "port": 443, "uuid": "` + id + `", "password": "p", "congestion-controller": "bbr", "reduce-rtt": true, "dialer-proxy": "a"},
	  {"name": "d", "type": "ss", "server": "h", "port": 443, "cipher": "aes-128-gcm", "password": "p"},
	  {"name": "e", "type": "openvpn", "server": "h", "port": 443}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	builds(t, r)
	if s := find(t, r, "a"); s.Transport.XHTTP.Mode != "packet-up" || s.Transport.XHTTP.Xmux.MaxConnections.To != 2 || s.TLS.ServerName != "s" {
		t.Errorf("a: %+v", s.Transport.XHTTP)
	}
	if h := find(t, r, "b").Hysteria2; h.Up != 3_750_000 || h.Down != 10_000_000 || h.HopMin != 10 || h.HopMax != 20 || len(h.Ports) != 2 {
		t.Errorf("b: %+v", h)
	}
	if s := find(t, r, "c"); s.Via != "a" || !s.TUIC.EarlyData {
		t.Errorf("c: %+v", s)
	}
	if len(r.Servers) != 4 || !warned(r, "e: openvpn") {
		t.Errorf("warnings: %q", r.Warnings)
	}
}

func TestLinks(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	r := Links(strings.Join([]string{
		"vless://" + id + "@h.example.com:443?security=reality&pbk=" + pbk + "&sid=ab&sni=s&fp=chrome&flow=xtls-rprx-vision&type=tcp#NL 1 fast",
		"vless://" + id + "@h:443?security=tls&type=xhttp&path=%2Fx&mode=stream-up&extra=%7B%22scMaxEachPostBytes%22%3A500000%7D",
		"trojan://p%40ss@h:443?type=ws&path=%2Fws%3Fed%3D2048&host=c#T",
		"ss://" + b64([]byte("aes-256-gcm:pa:ss")) + "@h:8388#S",
		"ss://" + b64([]byte("aes-256-gcm:pass@h:8388")),
		"vmess://" + b64([]byte(`{"v":"2","ps":"V","add":"h","port":"443","id":"`+id+`","aid":"0","scy":"auto","net":"grpc","type":"multi","path":"g","tls":"tls","sni":"s"}`)),
		"hysteria2://p:w@h:443,5000-6000/?obfs=salamander&obfs-password=o&insecure=1&sni=s#H",
		"tuic://" + id + ":p@h:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3",
		"anytls://p@h:443?sni=s",
		"wireguard://" + strings.ReplaceAll(key, "=", "%3D") + "@h:51820?publickey=" + strings.ReplaceAll(key, "=", "%3D") + "&address=10.0.0.2%2F32&reserved=1%2C2%2C3&mtu=1280",
		"# a comment", "",
		"ssr://abc",
	}, "\n"))
	builds(t, r)
	if len(r.Servers) != 10 {
		t.Fatalf("%d servers, warnings %q", len(r.Servers), r.Warnings)
	}
	if s := r.Servers[0]; s.Name != "NL 1 fast" || s.TLS.Reality.Key != pbk {
		t.Errorf("0: %+v", s)
	}
	if x := r.Servers[1].Transport.XHTTP; x.Mode != "stream-up" || x.ScMaxEachPostBytes.To != 500000 {
		t.Errorf("1: %+v", x)
	}
	if s := r.Servers[2]; s.Password != "p@ss" || s.Transport.Path != "/ws?ed=2048" || s.TLS == nil {
		t.Errorf("2: %+v", s)
	}
	if s := r.Servers[3]; s.Method != "aes-256-gcm" || s.Password != "pa:ss" {
		t.Errorf("3: %+v", s)
	}
	if s := r.Servers[4]; s.Password != "pass" || s.Port != 8388 {
		t.Errorf("4: %+v", s)
	}
	if s := r.Servers[5]; s.Name != "V" || s.Transport.ServiceName != "g" || !s.Transport.MultiMode {
		t.Errorf("5: %+v %+v", s, s.Transport)
	}
	if s := r.Servers[6]; s.Password != "p:w" || s.Port != 443 || !reflect.DeepEqual(s.Hysteria2.Ports, []string{"443,5000-6000"}) || !s.TLS.Insecure {
		t.Errorf("6: %+v %+v", s, s.Hysteria2)
	}
	if s := r.Servers[9]; !reflect.DeepEqual(s.WireGuard.Peers[0].Reserved, []int{1, 2, 3}) || s.WireGuard.MTU != 1280 {
		t.Errorf("9: %+v", s.WireGuard)
	}
	if len(r.Warnings) != 1 || strings.Contains(r.Warnings[0], "abc") {
		t.Errorf("warnings: %q", r.Warnings)
	}
}

func TestCircle(t *testing.T) {
	set, err := config.NewSet([]config.Server{
		{ID: "a", Protocol: config.SOCKS, Address: "h", Port: 1, Via: "b"}, {ID: "b", Protocol: config.SOCKS, Address: "h", Port: 1, Via: "a"},
	}, config.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := set.Outbound("a"); err == nil || !strings.Contains(err.Error(), "circle") {
		t.Error(err)
	}
}

func TestThirdLinks(t *testing.T) {
	url64 := base64.RawURLEncoding.EncodeToString
	r := Links(strings.Join([]string{
		"ssr://" + url64([]byte("h.example.com:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:"+url64([]byte("pa:ss"))+"/?obfsparam="+url64([]byte("cdn.example.com"))+"&protoparam="+url64([]byte("12:key"))+"&remarks="+url64([]byte("Имя")))),
		"ss://" + url64([]byte("aes-256-gcm:pass")) + "@h:8388/?plugin=v2ray-plugin%3Btls%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fws%3Bmux%3D0#V",
		"hysteria://h:443?auth=pw&upmbps=20&downmbps=100&obfs=xplus&obfsParam=o&peer=s&insecure=1",
		"ssh://u:p@h",
		"mierus://u:p@h?port=2000-2010&protocol=UDP&multiplexing=MULTIPLEXING_LOW",
		"naive+https://u:p@h",
		"snell://a-long-enough-psk@h:1?version=6",
		"trusttunnel://u:p@h:443?sni=s&quic=1",
	}, "\n"))
	builds(t, r)
	if len(r.Servers) != 8 || len(r.Warnings) > 0 {
		t.Fatalf("%d servers, warnings %q", len(r.Servers), r.Warnings)
	}
	if s := r.Servers[0]; s.Name != "Имя" || s.Address != "h.example.com" || s.Port != 8388 || s.Password != "pa:ss" || s.Method != "aes-256-cfb" ||
		*s.SSR != (config.SSR{Protocol: "auth_aes128_md5", ProtocolParam: "12:key", Obfs: "tls1.2_ticket_auth", ObfsParam: "cdn.example.com"}) {
		t.Errorf("0: %+v %+v", s, s.SSR)
	}
	if s := r.Servers[1]; s.Transport.Type != "ws" || s.Transport.Mux != "" || s.Transport.Path != "/ws" || s.TLS == nil || s.TLS.ServerName != "cdn.example.com" {
		t.Errorf("1: %+v %+v", s, s.Transport)
	}
	if h := r.Servers[2].Hysteria1; h.Up != 20*125000 || h.Obfs != "o" || r.Servers[2].TLS.ServerName != "s" {
		t.Errorf("2: %+v", h)
	}
	if s := r.Servers[3]; s.Port != 22 || s.Username != "u" {
		t.Errorf("3: %+v", s)
	}
	if m := r.Servers[4].Mieru; m.Ports != "2000-2010" || !m.UDP {
		t.Errorf("4: %+v", m)
	}
	if s := r.Servers[5]; s.Port != 443 || s.TLS == nil {
		t.Errorf("5: %+v", s)
	}
}

func TestPluginOptions(t *testing.T) {
	for _, c := range []struct {
		name, options string
		want          map[string]any
	}{
		{"obfs-local", "obfs=tls;obfs-host=a.example", map[string]any{"mode": "tls", "host": "a.example"}},
		{"obfs-local", "", map[string]any{"mode": "http"}},
		{"v2ray-plugin", `tls;path=/a\;b\=c;mux=0;host=h`, map[string]any{"tls": "true", "path": "/a;b=c", "mux": false, "host": "h"}},
	} {
		if got := sip003(c.name, c.options); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %q: %v", c.name, c.options, got)
		}
	}
}
