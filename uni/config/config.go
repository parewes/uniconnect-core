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

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/dns"
	"github.com/parewes/uniconnect-core/v2/uni/proto/anytls"
	"github.com/parewes/uniconnect-core/v2/uni/proto/hysteria2"
	"github.com/parewes/uniconnect-core/v2/uni/proto/proxy"
	"github.com/parewes/uniconnect-core/v2/uni/proto/ss"
	"github.com/parewes/uniconnect-core/v2/uni/proto/trojan"
	"github.com/parewes/uniconnect-core/v2/uni/proto/tuic"
	"github.com/parewes/uniconnect-core/v2/uni/proto/vless"
	"github.com/parewes/uniconnect-core/v2/uni/proto/vmess"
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
)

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
	Type            string            `json:"type"` // ws | httpupgrade | grpc | http | xhttp | mkcp | obfs-http | obfs-tls | shadowtls | restls
	Path            string            `json:"path,omitempty"`
	Host            string            `json:"host,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	EarlyData       int               `json:"early_data,omitempty"`
	EarlyDataHeader string            `json:"early_data_header,omitempty"`
	ServiceName     string            `json:"service_name,omitempty"`
	MultiMode       bool              `json:"multi_mode,omitempty"`
	XHTTP           *stream.XHTTP     `json:"xhttp,omitempty"`
	KCP             *stream.KCP       `json:"kcp,omitempty"`      // mkcp
	Download        *Download         `json:"download,omitempty"` // xhttp: another way for the downlink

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
	if len(s.Unblock) > 0 {
		return nil, errors.New("unblock is not moved to the new engine yet")
	}
	if s.Protocol != WireGuardP && (s.Address == "" || s.Port == 0 && (s.Mieru == nil || s.Mieru.Ports == "")) {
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
		return vless.New(vless.Config{Server: to, ID: s.UUID, Flow: s.Flow, Encryption: s.Encryption, PlainUDP: s.PlainUDP, Stream: st}, via)
	case VMess:
		return vmess.New(vmess.Config{Server: to, ID: s.UUID, Security: s.Security, PlainUDP: s.PlainUDP, Stream: st}, via)
	case Trojan:
		return trojan.New(trojan.Config{Server: to, Password: s.Password, Stream: st}, via)
	case Shadowsocks:
		o, err := ss.New(ss.Config{Server: to, Method: s.Method, Password: s.Password, Stream: st}, via)
		if err == nil && s.UDPOverTCP {
			o = overTCP{o}
		}
		return o, err
	case SOCKS:
		return proxy.NewSOCKS5(proxy.Config{Server: to, Username: s.Username, Password: s.Password, TLS: st.TLS}, via)
	case HTTP:
		return proxy.NewHTTP(proxy.Config{Server: to, Username: s.Username, Password: s.Password, TLS: st.TLS}, via)
	case Hysteria:
		c := hysteria2.Config{Server: to, Password: s.Password, TLS: over}
		if h := s.Hysteria2; h != nil {
			c.Ports, c.HopMin, c.HopMax = h.Ports, time.Duration(h.HopMin)*time.Second, time.Duration(h.HopMax)*time.Second
			c.Obfs, c.ObfsPassword, c.GeckoMin, c.GeckoMax = h.Obfs, h.ObfsPassword, h.GeckoMin, h.GeckoMax
			c.Up, c.Down, c.BBRProfile = h.Up, h.Down, h.BBRProfile
		}
		return hysteria2.New(c, via)
	case Tuic:
		c := tuic.Config{Server: to, ID: s.UUID, Password: s.Password, TLS: over}
		if t := s.TUIC; t != nil {
			c.Congestion, c.UDPStreams, c.EarlyData, c.Heartbeat = t.Congestion, t.UDPStreams, t.EarlyData, time.Duration(t.Heartbeat)*time.Millisecond
		}
		return tuic.New(c, via)
	case AnyTLSProto:
		c := anytls.Config{Server: to, Password: s.Password, Stream: st}
		if a := s.AnyTLS; a != nil {
			c.IdleTimeout, c.MinIdle = time.Duration(a.IdleTimeout)*time.Second, a.MinIdle
		}
		return anytls.New(c, via)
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
	if o, err := s.third(to, st, over, via, env); o != nil || err != nil {
		return o, err
	}
	return nil, fmt.Errorf("unknown protocol %q", s.Protocol)
}

// Set builds servers when they are asked for, each once, together with the ones they go through.
type Set struct {
	env     Env
	servers map[string]*Server

	mu     sync.Mutex
	built  map[string]uni.Outbound
	closed bool
}

func NewSet(servers []Server, env Env) (*Set, error) {
	if env.Direct == nil {
		env.Direct = &uni.Direct{}
	}
	s := &Set{env: env, servers: map[string]*Server{}, built: map[string]uni.Outbound{}}
	for i := range servers {
		id := servers[i].ID
		if id == "" || s.servers[id] != nil {
			return nil, fmt.Errorf("server %d: empty or repeated id %q", i, id)
		}
		s.servers[id] = &servers[i]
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
