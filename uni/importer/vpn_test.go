package importer

import (
	"strings"
	"testing"

	"github.com/parewes/uniconnect-core/v2/uni/config"
)

const profile = `# a profile
client
dev tun
proto udp
remote vpn.example 443 tcp-client
remote second.example
cipher AES-256-CBC
data-ciphers AES-256-GCM:AES-256-CBC
auth SHA256
comp-lzo no
verify-x509-name "The Server" name
key-direction 1
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
MA==
-----END CERTIFICATE-----
</ca>
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
00
-----END OpenVPN Static key V1-----
</tls-auth>
<auth-user-pass>
user
pass word
</auth-user-pass>
`

func TestOVPN(t *testing.T) {
	if !LooksLikeOVPN(profile) || LooksLikeOVPN("vless://a@b:1") {
		t.Fatal("it is not told")
	}
	r, err := OVPN(strings.ReplaceAll(profile, "\n", "\r\n"))
	if err != nil || len(r.Servers) != 1 {
		t.Fatal(r, err)
	}
	s := r.Servers[0]
	x := s.OpenVPN
	if s.Address != "vpn.example" || s.Port != 443 || !x.TCP || s.Username != "user" || s.Password != "pass word" || x.Cipher != "AES-256-CBC" || len(x.Ciphers) != 2 ||
		x.Auth != "SHA256" || x.Framing != "comp-lzo no" || x.Name != "The Server" || x.KeyDirection != "1" || !strings.HasPrefix(x.CA, "-----BEGIN") || !strings.Contains(x.TLSAuth, "Static key") {
		t.Errorf("%+v %+v", s, x)
	}
	for _, bad := range []string{strings.Replace(profile, "dev tun", "dev tap0", 1), profile + "cert client.crt\n", "client\nremote a.example\nauth-user-pass\n"} {
		if _, err := OVPN(bad); err == nil {
			t.Errorf("taken: %.40q", bad)
		}
	}
}

func TestVPNLinks(t *testing.T) {
	r := Links("openconnect://user:p%40ss@vpn.example/staff?group=Sales#Office\nikev2://user:pass@vpn.example?remote-id=gw.example#Home\nl2tp://user:pass@192.0.2.1?psk=secret#Old")
	if len(r.Servers) != 3 {
		t.Fatal(r.Servers, r.Warnings)
	}
	a, b, c := r.Servers[0], r.Servers[1], r.Servers[2]
	if a.Protocol != config.OpenConnectProto || a.Password != "p@ss" || a.OpenConnect.Group != "Sales" || a.OpenConnect.Path != "/staff" || a.Name != "Office" {
		t.Errorf("%+v", a)
	}
	if b.Protocol != config.IKEv2Proto || b.Username != "user" || b.IPsec.RemoteID != "gw.example" {
		t.Errorf("%+v", b)
	}
	if c.Protocol != config.L2TPProto || c.IPsec.PSK != "secret" || c.Address != "192.0.2.1" {
		t.Errorf("%+v", c)
	}
}
