// Package config is the format of servers UniConnect has of its own: one for all protocols, whatever program a
// subscription was made for. Package importer translates the others into it.
package config

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/unblock"
	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/dns"
	"github.com/parewes/uniconnect-core/v2/uni/group"
	"github.com/parewes/uniconnect-core/v2/uni/proto/hysteria2"
	"github.com/parewes/uniconnect-core/v2/uni/proto/vless"
	"github.com/parewes/uniconnect-core/v2/uni/proto/wg"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
)

// Server is one server. Which of the fields matter depends on the protocol.
type Server struct {
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
	Protocol string `json:"protocol"` // see the constants
	Address  string `json:"address,omitempty"`
	Port     uint16 `json:"port,omitempty"`
	Via      string `json:"via,omitempty"` // id of the server this one is reached through

	UUID       string `json:"uuid,omitempty"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	Method     string `json:"method,omitempty"`       // shadowsocks
	Security   string `json:"security,omitempty"`     // vmess
	Flow       string `json:"flow,omitempty"`         // vless
	Encryption string `json:"encryption,omitempty"`   // vless
	PlainUDP   bool   `json:"plain_udp,omitempty"`    // vless, vmess: for servers without XUDP
	UDPOverTCP bool   `json:"udp_over_tcp,omitempty"` // shadowsocks, naive: version 2 of sing-box

	Multiplex *Multiplex `json:"multiplex,omitempty"`
	TLS       *TLS       `json:"tls,omitempty"`
	Transport *Transport `json:"transport,omitempty"`

	Hysteria2 *Hysteria2 `json:"hysteria2,omitempty"`
	TUIC      *TUIC      `json:"tuic,omitempty"`
	AnyTLS    *AnyTLS    `json:"anytls,omitempty"`
	WireGuard *WireGuard `json:"wireguard,omitempty"`

	Hysteria1   *Hysteria1   `json:"hysteria,omitempty"`
	SSH         *SSH         `json:"ssh,omitempty"`
	Snell       *Snell       `json:"snell,omitempty"` // the password is the psk
	SSR         *SSR         `json:"ssr,omitempty"`
	Mieru       *Mieru       `json:"mieru,omitempty"`
	Sudoku      *Sudoku      `json:"sudoku,omitempty"` // the password is the key
	Naive       *Naive       `json:"naive,omitempty"`
	TrustTunnel *TrustTunnel `json:"trusttunnel,omitempty"`
	DNSTT       *DNSTT       `json:"dnstt,omitempty"`
	OpenVPN     *OpenVPN     `json:"openvpn,omitempty"`
	OpenConnect *OpenConnect `json:"openconnect,omitempty"`
	IPsec       *IPsec       `json:"ipsec,omitempty"` // ikev2 and l2tp

	Unblock json.RawMessage `json:"unblock,omitempty"`
}

const (
	VLESS       = "vless"
	VMess       = "vmess"
	Trojan      = "trojan"
	Shadowsocks = "shadowsocks"
	SOCKS       = "socks"
	HTTP        = "http"
	Hysteria    = "hysteria2"
	Tuic        = "tuic"
	AnyTLSProto = "anytls"
	WireGuardP  = "wireguard" // AmneziaWG too

	HysteriaV1   = "hysteria"
	SSHProto     = "ssh"
	SnellProto   = "snell"
	ShadowsocksR = "ssr"
	MieruProto   = "mieru"
	SudokuProto  = "sudoku"
	NaiveProto   = "naive"
	Trust        = "trusttunnel"
	GostRelay    = "gost-relay"
	// Pipe is only a transport: whatever goes via it reaches the server behind it. ShadowTLS in front of Shadowsocks.
	Pipe = "pipe"

	OpenVPNProto     = "openvpn"
	OpenConnectProto = "openconnect" // Cisco AnyConnect
	IKEv2Proto       = "ikev2"
	L2TPProto        = "l2tp" // over IPsec
	DNSTTProto       = "dnstt"
)

// Multiplex carries many connections in a few.
type Multiplex struct {
	// Protocol: h2mux (default), smux and yamux for servers of sing-box; cool for VLESS on servers of Xray.
	Protocol       string `json:"protocol,omitempty"`
	MaxConnections int    `json:"max_connections,omitempty"`
	MinStreams     int    `json:"min_streams,omitempty"`
	MaxStreams     int    `json:"max_streams,omitempty"`
	Padding        bool   `json:"padding,omitempty"`
	OnlyTCP        bool   `json:"only_tcp,omitempty"`
	// These are for cool.
	Concurrency    int    `json:"concurrency,omitempty"`
	UDPConcurrency int    `json:"udp_concurrency,omitempty"`
	UDP443         string `json:"udp443,omitempty"` // reject (default), allow, skip
}

// Cool is the protocol of Xray.
const Cool = "cool"

type TLS struct {
	ServerName  string   `json:"sni,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Insecure    bool     `json:"insecure,omitempty"`
	Pins        []string `json:"pins,omitempty"` // SHA-256 of the certificate, hex
	Reality     *Reality `json:"reality,omitempty"`
	ECH         *ECH     `json:"ech,omitempty"`
}

// ECH hides the name of the site. Without a config its keys come from DNS.
type ECH struct {
	Config string `json:"config,omitempty"` // an ECHConfigList in base64
	Name   string `json:"name,omitempty"`   // whose keys to ask for; empty: of the sni
	DNS    string `json:"dns,omitempty"`    // "https://1.1.1.1/dns-query", "udp://1.1.1.1"; empty: the DNS of the program
}

type Reality struct {
	Key     string `json:"key"`      // public key, base64
	ShortID string `json:"short_id"` // hex
	MLDSA65 string `json:"mldsa65,omitempty"`
	SpiderX string `json:"spider_x,omitempty"`
}

type Transport struct {
	Type            string             `json:"type"` // ws | httpupgrade | grpc | http | xhttp | mkcp | http-header | obfs-http | obfs-tls | shadowtls | restls
	Path            string             `json:"path,omitempty"`
	Host            string             `json:"host,omitempty"`
	Headers         map[string]string  `json:"headers,omitempty"`
	EarlyData       int                `json:"early_data,omitempty"`
	EarlyDataHeader string             `json:"early_data_header,omitempty"`
	ServiceName     string             `json:"service_name,omitempty"`
	MultiMode       bool               `json:"multi_mode,omitempty"`
	XHTTP           *stream.XHTTP      `json:"xhttp,omitempty"`
	KCP             *stream.KCP        `json:"kcp,omitempty"`      // mkcp
	Header          *stream.HTTPHeader `json:"header,omitempty"`   // http-header
	Download        *Download          `json:"download,omitempty"` // xhttp: another way for the downlink

	Mux      string `json:"mux,omitempty"`      // ws: v2ray | gost, for the plugins of Shadowsocks
	Password string `json:"password,omitempty"` // shadowtls, restls
	Version  int    `json:"version,omitempty"`  // shadowtls; of smux with mux: gost
	Script   string `json:"script,omitempty"`   // restls
	Hint     string `json:"hint,omitempty"`     // restls: tls12 | tls13
}

type Download struct {
	Address   string     `json:"address"`
	Port      uint16     `json:"port"`
	TLS       *TLS       `json:"tls,omitempty"`
	Transport *Transport `json:"transport,omitempty"`
}

type Hysteria2 struct {
	Ports        []string `json:"ports,omitempty"`
	HopMin       int      `json:"hop_min,omitempty"` // seconds
	HopMax       int      `json:"hop_max,omitempty"`
	Obfs         string   `json:"obfs,omitempty"`
	ObfsPassword string   `json:"obfs_password,omitempty"`
	GeckoMin     int      `json:"gecko_min,omitempty"`
	GeckoMax     int      `json:"gecko_max,omitempty"`
	Up           uint64   `json:"up,omitempty"` // bytes per second
	Down         uint64   `json:"down,omitempty"`
	BBRProfile   string   `json:"bbr_profile,omitempty"`
}

type Hysteria1 struct {
	Auth   string   `json:"auth,omitempty"` // base64, instead of the password
	Ports  []string `json:"ports,omitempty"`
	HopMin int      `json:"hop_min,omitempty"` // seconds
	HopMax int      `json:"hop_max,omitempty"`
	Up     uint64   `json:"up"` // bytes per second
	Down   uint64   `json:"down"`
	Obfs   string   `json:"obfs,omitempty"`   // a password
	WeChat bool     `json:"wechat,omitempty"` // looks like a video call
}

type SSH struct {
	PrivateKey    string   `json:"private_key,omitempty"` // PEM
	Passphrase    string   `json:"passphrase,omitempty"`
	HostKeys      []string `json:"host_keys,omitempty"` // "ssh-ed25519 AAAA…"
	ClientVersion string   `json:"client_version,omitempty"`
}

type Snell struct {
	Version int    `json:"version,omitempty"` // 1…6, 4 by default
	Mode    string `json:"mode,omitempty"`    // of version 6
	Reuse   bool   `json:"reuse,omitempty"`
}

type SSR struct {
	Protocol      string `json:"protocol,omitempty"`
	ProtocolParam string `json:"protocol_param,omitempty"`
	Obfs          string `json:"obfs,omitempty"`
	ObfsParam     string `json:"obfs_param,omitempty"`
}

type Mieru struct {
	Ports        string `json:"ports,omitempty"` // "2000-3000"
	UDP          bool   `json:"udp,omitempty"`   // the server listens to UDP
	Multiplexing string `json:"multiplexing,omitempty"`
	Handshake    string `json:"handshake,omitempty"`
	Pattern      string `json:"traffic_pattern,omitempty"`
}

type Sudoku struct {
	TableType  string   `json:"table_type,omitempty"`
	Tables     []string `json:"tables,omitempty"`
	PaddingMin *int     `json:"padding_min,omitempty"` // percent, 10 by default
	PaddingMax *int     `json:"padding_max,omitempty"` // 30
	Packed     bool     `json:"packed,omitempty"`
	NoMask     bool     `json:"no_mask,omitempty"` // no false HTTP request in front
	PathRoot   string   `json:"path_root,omitempty"`
}

type Naive struct {
	QUIC    bool              `json:"quic,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

type TrustTunnel struct {
	QUIC       bool   `json:"quic,omitempty"`
	BBRProfile string `json:"bbr_profile,omitempty"`
}

// OpenVPN is a profile (.ovpn) in other words. Certificates and keys are the PEM text itself, not files.
type OpenVPN struct {
	TCP          bool     `json:"tcp,omitempty"`
	CA           string   `json:"ca,omitempty"`
	Cert         string   `json:"cert,omitempty"`
	Key          string   `json:"key,omitempty"`
	TLSAuth      string   `json:"tls_auth,omitempty"`
	TLSCrypt     string   `json:"tls_crypt,omitempty"`
	TLSCryptV2   string   `json:"tls_crypt_v2,omitempty"`
	KeyDirection string   `json:"key_direction,omitempty"`
	Ciphers      []string `json:"ciphers,omitempty"`
	Cipher       string   `json:"cipher,omitempty"`
	Auth         string   `json:"auth,omitempty"`    // the digest
	Name         string   `json:"name,omitempty"`    // what the certificate of the server has to say
	Framing      string   `json:"framing,omitempty"` // "comp-lzo no", "compress stub-v2"
	Insecure     bool     `json:"insecure,omitempty"`
	MTU          int      `json:"mtu,omitempty"`
}

// OpenConnect: the rest is the name, the password and the TLS of the server.
type OpenConnect struct {
	Group string `json:"group,omitempty"`
	Path  string `json:"path,omitempty"`
	MTU   int    `json:"mtu,omitempty"`
}

// IPsec: the name and the password are those of the server. L2TP takes only the shared key of these.
type IPsec struct {
	PSK      string `json:"psk,omitempty"`
	Cert     string `json:"cert,omitempty"` // PEM, as the key and the CA
	Key      string `json:"key,omitempty"`
	CA       string `json:"ca,omitempty"`
	LocalID  string `json:"local_id,omitempty"`
	RemoteID string `json:"remote_id,omitempty"`
	Insecure bool   `json:"insecure,omitempty"`
	MTU      int    `json:"mtu,omitempty"`
}

// usualPorts are for protocols whose port nobody writes.
var usualPorts = map[string]uint16{OpenVPNProto: 1194, OpenConnectProto: 443, IKEv2Proto: 500, L2TPProto: 500}

// DNSTT is only a way to a server: another one goes via it.
type DNSTT struct {
	Domain     string `json:"domain"`
	PublicKey  string `json:"public_key"`
	Resolver   string `json:"resolver"` // https://…/dns-query, tls://host:853, udp://host:53
	ServerName string `json:"sni,omitempty"`
	Insecure   bool   `json:"insecure,omitempty"`
	Senders    int    `json:"senders,omitempty"`
}

type TUIC struct {
	Congestion string `json:"congestion,omitempty"`
	UDPStreams bool   `json:"udp_streams,omitempty"`
	EarlyData  bool   `json:"early_data,omitempty"`
	Heartbeat  int    `json:"heartbeat_ms,omitempty"`
}

type AnyTLS struct {
	IdleTimeout int `json:"idle_timeout,omitempty"` // seconds
	MinIdle     int `json:"min_idle,omitempty"`
}

type WireGuard struct {
	PrivateKey string      `json:"private_key"`
	Addresses  []string    `json:"addresses"`
	MTU        int         `json:"mtu,omitempty"`
	Peers      []Peer      `json:"peers"`
	Amnezia    *wg.Amnezia `json:"amnezia,omitempty"`
}

type Peer struct {
	Address      string   `json:"address"`
	Port         uint16   `json:"port"`
	PublicKey    string   `json:"public_key"`
	PreSharedKey string   `json:"pre_shared_key,omitempty"`
	AllowedIPs   []string `json:"allowed_ips,omitempty"`
	Reserved     []int    `json:"reserved,omitempty"`
	Keepalive    int      `json:"keepalive,omitempty"`
}

// Group is several servers as one.
type Group struct {
	ID       string   `json:"id"`
	Type     string   `json:"type"` // select | urltest | balance | random | round-robin | least-load
	Members  []string `json:"members"`
	Default  string   `json:"default,omitempty"`
	URL      string   `json:"url,omitempty"`
	Interval string   `json:"interval,omitempty"`
	// Tolerance is for urltest: another server has to be faster by so many milliseconds; 0: 50.
	Tolerance int `json:"tolerance,omitempty"`
	// Interrupt: when another server is chosen, connections through the one before are closed.
	Interrupt bool `json:"interrupt,omitempty"`

	// How a balancer of Xray measures and picks. Only the importer knows these.
	Probe *group.Probe `json:"-"`
	Load  group.Load   `json:"-"`
}

// Env is what the servers need from the program around them.
type Env struct {
	// Direct reaches the servers that have no Via.
	Direct uni.Dialer
	// Resolve is for the names inside of IP tunnels; nil: the resolver of the system.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// RootCAs are trusted instead of those of the system; nil: those of the system.
	RootCAs *x509.CertPool
	// ECH asks the DNS of the program for the keys of a name; nil: only a server that names a DNS server can go without keys.
	ECH func(ctx context.Context, name string) (list []byte, ttl time.Duration, err error)
}

// equip gives the TLS of a server what comes from the program.
func (e Env) equip(s *stream.Config, via uni.Dialer) {
	if s.TLS != nil {
		s.TLS.RootCAs = e.RootCAs
		if s.TLS.ECH != nil {
			s.TLS.ECH.Ask = func(ctx context.Context, name, server string) ([]byte, time.Duration, error) {
				switch {
				case server != "":
					return dns.AskECH(ctx, server, name, via, e.RootCAs)
				case e.ECH == nil:
					return nil, 0, errors.New("there is no DNS to ask")
				}
				return e.ECH(ctx, name)
			}
		}
	}
	if s.XHTTP != nil && s.XHTTP.Download != nil {
		e.equip(s.XHTTP.Download, via)
	}
}

// Base64 decodes any of the four kinds: panels do not agree on one.
func Base64(s string) ([]byte, error) {
	s = strings.TrimRight(strings.NewReplacer("-", "+", "_", "/", "\n", "", "\r", "", " ", "").Replace(s), "=")
	return base64.RawStdEncoding.DecodeString(s)
}

func (t *TLS) build() (*tlsx.Config, error) {
	if t == nil {
		return nil, nil
	}
	c := &tlsx.Config{ServerName: t.ServerName, ALPN: t.ALPN, Fingerprint: t.Fingerprint, Insecure: t.Insecure}
	for _, p := range t.Pins {
		b, err := hex.DecodeString(strings.ReplaceAll(p, ":", ""))
		if err != nil {
			return nil, fmt.Errorf("tls: bad certificate hash %q", p)
		}
		c.PinnedSHA256 = append(c.PinnedSHA256, b)
	}
	if e := t.ECH; e != nil {
		c.ECH = &tlsx.ECH{Name: e.Name, DNS: e.DNS}
		if e.Config != "" {
			var err error
			if c.ECH.List, err = Base64(e.Config); err != nil || len(c.ECH.List) == 0 {
				return nil, errors.New("tls: the keys of ECH are not in base64")
			}
		}
	}
	if r := t.Reality; r != nil {
		key, err := Base64(r.Key)
		if err != nil {
			return nil, errors.New("reality: bad public key")
		}
		id, err := hex.DecodeString(r.ShortID)
		if err != nil {
			return nil, fmt.Errorf("reality: bad short id %q", r.ShortID)
		}
		c.Reality = &tlsx.Reality{PublicKey: key, ShortID: id, SpiderX: r.SpiderX}
		if r.MLDSA65 != "" {
			if c.Reality.MLDSA65, err = Base64(r.MLDSA65); err != nil {
				return nil, errors.New("reality: bad ML-DSA-65 key")
			}
		}
	}
	return c, nil
}

func streamOf(t *TLS, tr *Transport) (s stream.Config, err error) {
	if s.TLS, err = t.build(); err != nil || tr == nil {
		return
	}
	s.Type, s.Path, s.Host, s.Headers = tr.Type, tr.Path, tr.Host, tr.Headers
	s.EarlyData, s.EarlyDataHeader = tr.EarlyData, tr.EarlyDataHeader
	s.ServiceName, s.MultiMode = tr.ServiceName, tr.MultiMode
	s.Mux, s.Password, s.Version, s.Script, s.Hint = tr.Mux, tr.Password, tr.Version, tr.Script, tr.Hint
	if tr.XHTTP != nil {
		x := *tr.XHTTP
		s.XHTTP = &x
	}
	if tr.KCP != nil {
		s.KCP = *tr.KCP
	}
	if tr.Header != nil {
		s.Header = *tr.Header
	}
	if d := tr.Download; d != nil {
		if s.XHTTP == nil {
			s.XHTTP = &stream.XHTTP{}
		}
		if d.Transport != nil && d.Transport.Download != nil {
			return s, errors.New("xhttp: a downlink cannot have a downlink of its own")
		}
		down, err := streamOf(d.TLS, d.Transport)
		if err != nil {
			return s, fmt.Errorf("downlink: %w", err)
		}
		s.XHTTP.Download, s.XHTTP.DownloadServer = &down, uni.NewTarget(d.Address, d.Port)
	}
	return
}

// Build makes an outbound. Nothing is dialed; a mistake in the config is an error here, not on the first connection.
func (s *Server) Build(via uni.Dialer, env Env) (uni.Outbound, error) {
	o, err := s.build(via, env)
	m := s.Multiplex
	if err != nil || m == nil || m.Protocol == Cool {
		return o, err
	}
	switch s.Protocol {
	case VLESS, VMess, Trojan, Shadowsocks:
		if s.UDPOverTCP {
			err = errors.New("multiplexing and UDP over TCP exclude each other")
			break
		}
		var x uni.Outbound
		if x, err = multiplexed(m, o); err == nil {
			return x, nil
		}
	default:
		err = fmt.Errorf("%s with multiplexing is not in the new engine yet", s.Protocol)
	}
	_ = o.Close()
	return nil, err
}

func (s *Server) build(via uni.Dialer, env Env) (uni.Outbound, error) {
	if len(s.Unblock) > 0 && string(s.Unblock) != "null" {
		var o unblock.Options
		if err := json.Unmarshal(s.Unblock, &o); err != nil {
			return nil, fmt.Errorf("unblock: %w", err)
		}
		plan, err := unblock.Build(o)
		if err != nil {
			return nil, err
		}
		via = unblock.Over(via, plan)
	}
	if p := usualPorts[s.Protocol]; p != 0 && s.Port == 0 {
		x := *s
		x.Port = p
		s = &x
	}
	if s.Protocol != WireGuardP && s.Protocol != DNSTTProto && (s.Address == "" || s.Port == 0 && (s.Mieru == nil || s.Mieru.Ports == "")) {
		return nil, errors.New("no address or port")
	}
	to := uni.NewTarget(s.Address, s.Port)
	st, err := streamOf(s.TLS, s.Transport)
	if err != nil {
		return nil, err
	}
	env.equip(&st, via)
	over := tlsx.Config{} // protocols with a TLS of their own
	if st.TLS != nil {
		over = *st.TLS
	}
	if s.Transport != nil {
		switch s.Protocol {
		case VLESS, VMess, Trojan, Shadowsocks, AnyTLSProto, SnellProto, GostRelay, Pipe:
		default:
			return nil, fmt.Errorf("%s has no transports", s.Protocol)
		}
	}
	switch s.Protocol {
	case VLESS:
		c := vless.Config{Server: to, ID: s.UUID, Flow: s.Flow, Encryption: s.Encryption, PlainUDP: s.PlainUDP, Stream: st}
		if m := s.Multiplex; m != nil && m.Protocol == Cool {
			c.Multiplex = stream.MultiplexCool{Concurrency: m.Concurrency, UDPConcurrency: m.UDPConcurrency, UDP443: m.UDP443}
		}
		return vless.New(c, via)
	case Hysteria:
		c := hysteria2.Config{Server: to, Password: s.Password, TLS: over}
		if h := s.Hysteria2; h != nil {
			c.Ports, c.HopMin, c.HopMax = h.Ports, time.Duration(h.HopMin)*time.Second, time.Duration(h.HopMax)*time.Second
			c.Obfs, c.ObfsPassword, c.GeckoMin, c.GeckoMax = h.Obfs, h.ObfsPassword, h.GeckoMin, h.GeckoMax
			c.Up, c.Down, c.BBRProfile = h.Up, h.Down, h.BBRProfile
		}
		return hysteria2.New(c, via)
	case WireGuardP:
		w := s.WireGuard
		if w == nil {
			return nil, errors.New("wireguard: no keys")
		}
		c := wg.Config{PrivateKey: w.PrivateKey, Addresses: w.Addresses, MTU: w.MTU, Amnezia: w.Amnezia, Resolve: env.Resolve}
		for _, p := range w.Peers {
			peer := wg.Peer{Server: uni.NewTarget(p.Address, p.Port), PublicKey: p.PublicKey, PreSharedKey: p.PreSharedKey, AllowedIPs: p.AllowedIPs, Keepalive: p.Keepalive}
			for _, r := range p.Reserved {
				if r < 0 || r > 255 {
					return nil, errors.New("wireguard: bad reserved bytes")
				}
				peer.Reserved = append(peer.Reserved, byte(r))
			}
			c.Peers = append(c.Peers, peer)
		}
		return wg.New(c, via)
	}
	return s.other(to, st, over, via, env)
}

// Set builds servers when they are asked for, each once, together with the ones they go through.
type Set struct {
	env     Env
	servers map[string]*Server
	groups  map[string]*Group
	first   string // server

	mu     sync.Mutex
	built  map[string]uni.Outbound
	closed bool
}

func NewSet(servers []Server, env Env) (*Set, error) { return NewSetWithGroups(servers, nil, env) }

// NewSetWithGroups: a group is asked for like a server. Types: random, round-robin, urltest and least-load.
func NewSetWithGroups(servers []Server, groups []Group, env Env) (*Set, error) {
	if env.Direct == nil {
		env.Direct = &uni.Direct{}
	}
	s := &Set{env: env, servers: map[string]*Server{}, groups: map[string]*Group{}, built: map[string]uni.Outbound{}}
	for i := range servers {
		id := servers[i].ID
		if id == "" || s.servers[id] != nil {
			return nil, fmt.Errorf("server %d: empty or repeated id %q", i, id)
		}
		if s.servers[id] = &servers[i]; i == 0 {
			s.first = id
		}
	}
	for i := range groups {
		id := groups[i].ID
		if id == "" || s.servers[id] != nil || s.groups[id] != nil {
			return nil, fmt.Errorf("group %d: empty or repeated id %q", i, id)
		}
		s.groups[id] = &groups[i]
	}
	return s, nil
}

func (s *Set) Outbound(id string) (uni.Outbound, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("closed")
	}
	return s.get(id, nil)
}

func (s *Set) get(id string, path []string) (uni.Outbound, error) {
	if o := s.built[id]; o != nil {
		return o, nil
	}
	for _, p := range path {
		if p == id {
			return nil, fmt.Errorf("servers go through each other in a circle: %s", strings.Join(append(path, id), " → "))
		}
	}
	if g := s.groups[id]; g != nil {
		o, err := s.group(g, append(path, id))
		if err != nil {
			return nil, err
		}
		s.built[id] = o
		return o, nil
	}
	server := s.servers[id]
	if server == nil {
		return nil, fmt.Errorf("no server %q", id)
	}
	via := s.env.Direct
	if server.Via != "" {
		o, err := s.get(server.Via, append(path, id))
		if err != nil {
			return nil, err
		}
		via = o
	}
	o, err := server.Build(via, s.env)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", id, err)
	}
	s.built[id] = o
	return o, nil
}

func (s *Set) group(g *Group, path []string) (uni.Outbound, error) {
	c := group.Config{Probe: g.Probe, Load: g.Load}
	switch g.Type {
	case "random", "":
		c.Strategy = group.Random
	case "round-robin":
		c.Strategy = group.RoundRobin
	case "urltest":
		c.Strategy = group.LeastPing
	case "least-load":
		c.Strategy = group.LeastLoad
	default:
		return nil, fmt.Errorf("%s: a group of the type %s is not for the engine", g.ID, g.Type)
	}
	if (c.Strategy == group.LeastPing || c.Strategy == group.LeastLoad) && c.Probe == nil {
		return nil, fmt.Errorf("%s: nobody measures the servers of the group", g.ID)
	}
	for _, id := range g.Members {
		o, err := s.get(id, path)
		if err != nil {
			return nil, err
		}
		c.Members = append(c.Members, group.Member{Tag: id, Outbound: o})
	}
	if len(c.Members) == 0 {
		return nil, fmt.Errorf("%s: the group is empty", g.ID)
	}
	var err error
	if g.Default != "" {
		if c.Fallback, err = s.get(g.Default, path); err != nil {
			return nil, err
		}
	}
	if c.First, err = s.get(s.first, path); err != nil {
		c.First = c.Members[0].Outbound
	}
	if c.Probe != nil && c.Probe.Direct == nil {
		p := *c.Probe
		p.Direct = s.env.Direct
		c.Probe = &p
	}
	return group.New(c), nil
}

func (s *Set) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	var errs []error
	for _, o := range s.built {
		errs = append(errs, o.Close())
	}
	s.built = nil
	return errors.Join(errs...)
}
