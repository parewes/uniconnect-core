package importer

import (
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/parewes/uniconnect-core/v2/uni/config"
)

// VPNs that carry whole IP packets: OpenVPN, OpenConnect, IKEv2, L2TP.

func singboxVPN(n *node, typ string, s *config.Server) (known bool, err error) {
	pem := func(from *node, key string) string {
		if from == nil {
			return ""
		}
		if from.text(key+"_path") != "" {
			err = errors.New("a certificate in a file is not read: write its text")
		}
		if t, ok := from.find(key).(string); ok {
			return t
		}
		return strings.Join(from.list(key), "\n")
	}
	switch typ {
	case "openvpn", "openvpn-client":
		s.Protocol = config.OpenVPNProto
		x := &config.OpenVPN{TCP: strings.HasPrefix(n.text("network", "proto"), "tcp"), TLSAuth: n.text("tls_auth"), TLSCrypt: n.text("tls_crypt"), TLSCryptV2: n.text("tls_crypt_v2"),
			KeyDirection: n.text("key_direction"), Ciphers: n.list("ciphers"), Cipher: n.text("cipher"), Auth: n.text("auth"), Framing: n.text("framing"), MTU: n.whole("mtu")}
		if t := n.sub("tls"); t != nil {
			x.CA, x.Cert, x.Key, x.Name, x.Insecure = pem(t, "certificate"), pem(t, "client_certificate"), pem(t, "client_key"), t.text("server_name"), t.yes("insecure")
			t.skip("enabled")
		}
		s.OpenVPN, s.TLS = x, nil
	case "openconnect":
		s.Protocol = config.OpenConnectProto
		s.OpenConnect = &config.OpenConnect{Group: n.text("group"), Path: n.text("path"), MTU: n.whole("mtu")}
	case "ikev2", "l2tp":
		s.Protocol = typ
		s.IPsec = &config.IPsec{PSK: n.text("psk"), Cert: pem(n, "client_certificate"), Key: pem(n, "client_key"), CA: pem(n, "certificate"), LocalID: n.text("local_id"), RemoteID: n.text("remote_id"),
			Insecure: n.yes("insecure"), MTU: n.whole("mtu")}
	default:
		return false, nil
	}
	return true, err
}

func (r *Result) clashVPN(n *node, typ string, s *config.Server) (known bool, err error) {
	switch typ {
	case "openvpn":
	case "openconnect": // these three are words of UniConnect Desktop, Clash itself has not got them
		s.Protocol = config.OpenConnectProto
		s.OpenConnect = &config.OpenConnect{Group: n.text("group"), Path: n.text("path"), MTU: n.whole("mtu")}
		s.TLS = &config.TLS{ServerName: n.text("servername", "sni"), Insecure: n.yes("skip-cert-verify"), Fingerprint: n.text("client-fingerprint")}
		s.TLS.Pins, err = pins(n.list("fingerprint"))
		return true, err
	case "ikev2", "l2tp":
		s.Protocol = typ
		s.IPsec = &config.IPsec{PSK: n.text("psk"), Cert: n.text("cert"), Key: n.text("key"), CA: n.text("ca"), LocalID: n.text("local-id"), RemoteID: n.text("remote-id"),
			Insecure: n.yes("skip-cert-verify"), MTU: n.whole("mtu")}
		return true, nil
	default:
		return false, nil
	}
	s.Protocol = config.OpenVPNProto
	x := &config.OpenVPN{TCP: strings.HasPrefix(n.text("proto"), "tcp"), CA: n.text("ca"), Cert: n.text("cert"), Key: n.text("key"), TLSAuth: n.text("tls-auth"), TLSCrypt: n.text("tls-crypt"),
		TLSCryptV2: n.text("tls-crypt-v2"), KeyDirection: n.text("key-direction"), Ciphers: n.list("data-ciphers"), Cipher: n.text("cipher"), Auth: n.text("auth"),
		Name: n.text("servername", "sni"), Insecure: n.yes("skip-cert-verify"), MTU: n.whole("mtu")}
	if v := n.text("comp-lzo"); v != "" {
		x.Framing = "comp-lzo " + v
	}
	if dev := n.text("dev"); strings.HasPrefix(dev, "tap") {
		return true, errors.New("a tunnel that carries Ethernet (tap) is not possible here")
	}
	n.skip("remote-dns-resolve", "dns", "ip", "ping", "ping-restart")
	s.OpenVPN = x
	return true, nil
}

// linkVPN: openconnect://name:password@host/path?group=…, ikev2://name:password@host?psk=…, l2tp://name:password@host?psk=…
func linkVPN(scheme string, u *url.URL, q url.Values, s *config.Server) (known bool) {
	password, _ := u.User.Password()
	switch scheme {
	case "openconnect", "anyconnect":
		s.Protocol = config.OpenConnectProto
		s.OpenConnect = &config.OpenConnect{Group: q.Get("group"), Path: strings.TrimSuffix(u.Path, "/")}
		s.TLS = linkTLS(q)
	case "ikev2", "l2tp":
		s.Protocol = scheme
		s.IPsec = &config.IPsec{PSK: q.Get("psk"), LocalID: first(q.Get("local-id"), q.Get("local_id")), RemoteID: first(q.Get("remote-id"), q.Get("remote_id")), Insecure: flag(q, "insecure", "allowInsecure")}
	default:
		return false
	}
	s.Username, s.Password = u.User.Username(), password
	if s.Port == 0 {
		s.Port = map[string]uint16{config.OpenConnectProto: 443}[s.Protocol]
		if s.IPsec != nil {
			s.Port = 500
		}
	}
	return true
}

// ---------- a profile of OpenVPN ----------

var (
	ovpnRemote = regexp.MustCompile(`(?m)^[ \t]*remote[ \t]+\S`)
	ovpnBlock  = regexp.MustCompile(`(?s)<([a-z0-9-]+)>\s*\n(.*?)\n\s*</([a-z0-9-]+)>`)
)

// LooksLikeOVPN says whether the text is a profile of OpenVPN.
func LooksLikeOVPN(text string) bool {
	return ovpnRemote.MatchString(text) && (strings.Contains(text, "<ca>") || strings.Contains(text, "auth-user-pass") || regexp.MustCompile(`(?m)^[ \t]*(client|tls-client)[ \t\r]*$`).MatchString(text))
}

// OVPN reads a profile of OpenVPN. Files that it names are not there, so everything has to be inside of it.
func OVPN(text string) (*Result, error) {
	text = strings.ReplaceAll(text, "\r", "")
	blocks := map[string]string{}
	for _, m := range ovpnBlock.FindAllStringSubmatch(text, -1) {
		if m[1] == m[3] {
			blocks[m[1]] = strings.TrimSpace(m[2])
		}
	}
	r := &Result{}
	x := &config.OpenVPN{CA: blocks["ca"], Cert: blocks["cert"], Key: blocks["key"], TLSAuth: blocks["tls-auth"], TLSCrypt: blocks["tls-crypt"], TLSCryptV2: blocks["tls-crypt-v2"]}
	s := config.Server{ID: "openvpn", Protocol: config.OpenVPNProto, OpenVPN: x}
	proto, port, login := "", "", false
	var remotes [][]string
	for _, line := range strings.Split(ovpnBlock.ReplaceAllString(text, ""), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0][0] == '#' || f[0][0] == ';' {
			continue
		}
		arg := ""
		if len(f) > 1 {
			arg = strings.Trim(f[1], `"'`)
		}
		switch f[0] {
		case "remote":
			remotes = append(remotes, f[1:])
		case "proto":
			proto = arg
		case "port", "rport":
			port = arg
		case "cipher":
			x.Cipher = arg
		case "data-ciphers", "ncp-ciphers":
			x.Ciphers = strings.Split(arg, ":")
		case "auth":
			x.Auth = arg
		case "key-direction":
			x.KeyDirection = arg
		case "comp-lzo", "compress":
			x.Framing = strings.Join(f[:min(len(f), 2)], " ")
		case "verify-x509-name":
			x.Name = strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), f[0])), `"' `)
			if n := len(f); n > 2 && (f[n-1] == "name" || f[n-1] == "subject" || f[n-1] == "name-prefix") {
				x.Name = strings.Trim(strings.TrimSpace(strings.TrimSuffix(x.Name, f[n-1])), `"' `)
			}
		case "auth-user-pass":
			login = true
		case "dev", "dev-type":
			if strings.HasPrefix(arg, "tap") {
				return nil, errors.New("a tunnel that carries Ethernet (dev tap) is not possible here")
			}
		case "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "pkcs12":
			if arg != "[inline]" {
				return nil, errors.New("the profile names the file " + arg + ": put its text into the profile, between <" + f[0] + "> and </" + f[0] + ">")
			}
		}
	}
	if len(remotes) == 0 || len(remotes[0]) == 0 {
		return nil, errors.New("the profile names no server")
	}
	if len(remotes) > 1 {
		r.warn("the profile has %d servers, the first one is taken", len(remotes))
	}
	at := remotes[0]
	s.Address = at[0]
	if len(at) > 1 {
		port = at[1]
	}
	if len(at) > 2 {
		proto = at[2]
	}
	if n, err := strconv.ParseUint(first(port, "1194"), 10, 16); err == nil {
		s.Port = uint16(n)
	}
	x.TCP = strings.HasPrefix(proto, "tcp")
	if name, password, ok := strings.Cut(blocks["auth-user-pass"], "\n"); ok {
		s.Username, s.Password = strings.TrimSpace(name), strings.TrimSpace(password)
	} else if login && x.Cert == "" {
		return nil, errors.New("the server asks for a name and a password: put them into the profile, each on its own line between <auth-user-pass> and </auth-user-pass>")
	}
	s.Name = "OpenVPN " + s.Address
	r.Servers = append(r.Servers, s)
	return r, nil
}
