//go:build full && vpns

package config

// The VPNs of UniConnect Core Full against the servers that everybody uses: OpenVPN, ocserv, strongSwan, xl2tpd. Only on a
// machine of GitHub: it needs root, installs nothing, but writes to /etc and makes a network of its own.
//
//	this machine 10.200.0.1 --- 10.200.0.2 the servers, and behind them the site 10.201.0.1
//
// Nobody but the servers reaches the site, so what has opened came through a tunnel.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/ipnet"
)

const (
	vpnServer  = "10.200.0.2"
	vpnServer3 = "10.200.0.3"
	vpnServer4 = "10.200.0.4"
	vpnSite    = "10.201.0.1"
	vpnPass    = "p@ss word"
)

// TestVPNSite is not a test: it is the site, started inside of the network of the servers.
func TestVPNSite(t *testing.T) {
	if os.Getenv("VPN_SITE") == "" {
		t.Skip("only for TestVPNs")
	}
	block := make([]byte, 64<<10)
	for i := range block {
		block[i] = byte(i * 7)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/bytes", func(w http.ResponseWriter, _ *http.Request) {
		for range 128 {
			_, _ = w.Write(block)
		}
	})
	mux.HandleFunc("/sum", func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		_, _ = io.Copy(h, r.Body)
		_, _ = fmt.Fprintf(w, "%x", h.Sum(nil))
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, _ *http.Request) {
		for i := range 90 {
			_, _ = fmt.Fprintln(w, i)
			w.(http.Flusher).Flush()
			time.Sleep(500 * time.Millisecond)
		}
	})
	pc, err := net.ListenPacket("udp", vpnSite+":7")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		b := make([]byte, 64<<10)
		for {
			n, from, err := pc.ReadFrom(b)
			if err == nil {
				_, _ = pc.WriteTo(b[:n], from)
			}
		}
	}()
	t.Fatal(http.ListenAndServe(vpnSite+":80", mux))
}

type vpnLab struct {
	t             *testing.T
	dir           string
	ca, caKey     string
	cert, key     string // of the server
	user, userKey string // of a client
	mu            sync.Mutex
	logs          map[string]*bytes.Buffer
}

type lockedBuffer struct {
	l *vpnLab
	b *bytes.Buffer
}

func (w lockedBuffer) Write(p []byte) (int, error) {
	w.l.mu.Lock()
	defer w.l.mu.Unlock()
	return w.b.Write(p)
}

func (l *vpnLab) run(name string, args ...string) string {
	l.t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		l.t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

// serve starts a server inside of the network.
func (l *vpnLab) serve(title string, env []string, args ...string) {
	l.t.Helper()
	b := &bytes.Buffer{}
	l.logs[title] = b
	c := exec.Command("ip", append([]string{"netns", "exec", "vpn"}, args...)...)
	c.Env = append(os.Environ(), env...)
	c.Stdout, c.Stderr = lockedBuffer{l, b}, lockedBuffer{l, b}
	if err := c.Start(); err != nil {
		l.t.Fatal(title, err)
	}
	l.t.Cleanup(func() {
		_ = c.Process.Signal(os.Interrupt)
		time.Sleep(300 * time.Millisecond)
		_ = c.Process.Kill()
		_ = c.Wait()
	})
}

func (l *vpnLab) log(title string, lines int) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	all := strings.Split(strings.TrimSpace(l.logs[title].String()), "\n")
	return strings.Join(all[max(0, len(all)-lines):], "\n")
}

func (l *vpnLab) file(name, text string) string {
	l.t.Helper()
	path := name
	if !filepath.IsAbs(name) {
		path = filepath.Join(l.dir, name)
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		l.t.Fatal(err)
	}
	return path
}

func (l *vpnLab) certificates() {
	encode := func(kind string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	key := func(k any) string {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			l.t.Fatal(err)
		}
		return encode("PRIVATE KEY", der)
	}
	caKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	from, to := time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: from, NotAfter: to, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		l.t.Fatal(err)
	}
	l.ca = encode("CERTIFICATE", der)
	srvKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	srv := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "vpn.test"}, DNSNames: []string{"vpn.test"}, IPAddresses: []net.IP{net.ParseIP(vpnServer)}, NotBefore: from, NotAfter: to,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if der, err = x509.CreateCertificate(rand.Reader, srv, ca, &srvKey.PublicKey, caKey); err != nil {
		l.t.Fatal(err)
	}
	l.cert, l.key = encode("CERTIFICATE", der), key(srvKey)
	userKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	user := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "client.test"}, DNSNames: []string{"client.test"}, NotBefore: from, NotAfter: to,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if der, err = x509.CreateCertificate(rand.Reader, user, ca, &userKey.PublicKey, caKey); err != nil {
		l.t.Fatal(err)
	}
	l.user, l.userKey = encode("CERTIFICATE", der), key(userKey)
	l.file("ca.pem", l.ca)
	l.file("server.pem", l.cert)
	l.file("server.key", l.key)
}

func (l *vpnLab) network() {
	_ = exec.Command("ip", "netns", "del", "vpn").Run()
	l.run("ip", "netns", "add", "vpn")
	l.t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", "vpn").Run() })
	l.run("ip", "link", "add", "vpnhost", "type", "veth", "peer", "name", "eth0", "netns", "vpn")
	l.run("ip", "addr", "add", "10.200.0.1/24", "dev", "vpnhost")
	l.run("ip", "link", "set", "vpnhost", "up")
	in := func(args ...string) { l.run("ip", append([]string{"netns", "exec", "vpn"}, args...)...) }
	in("ip", "link", "set", "lo", "up")
	for _, a := range []string{vpnServer, vpnServer3, vpnServer4} { // strongSwan chooses the ciphers by the address, before it knows who comes
		in("ip", "addr", "add", a+"/24", "dev", "eth0")
	}
	in("ip", "link", "set", "eth0", "up")
	in("ip", "addr", "add", vpnSite+"/32", "dev", "lo")
	in("ip", "route", "add", "default", "via", "10.200.0.1") // servers want to have one
	in("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
	in("iptables", "-A", "INPUT", "-i", "eth0", "-d", vpnSite, "-m", "policy", "--dir", "in", "--pol", "none", "-j", "DROP") // what has come out of IPsec may pass
}

func (l *vpnLab) openvpn() (list []vpnCase) {
	login := l.file("login.sh", "#!/bin/sh\n[ \"$(sed -n 1p \"$1\")\" = user ] && [ \"$(sed -n 2p \"$1\")\" = '"+vpnPass+"' ]\n")
	_ = os.Chmod(login, 0o755)
	_ = os.Chmod(l.dir, 0o755)
	static := l.run("openvpn", "--genkey", "secret", "/dev/stdout")
	l.run("openvpn", "--genkey", "tls-crypt-v2-server", filepath.Join(l.dir, "v2.key"))
	l.run("openvpn", "--tls-crypt-v2", filepath.Join(l.dir, "v2.key"), "--genkey", "tls-crypt-v2-client", filepath.Join(l.dir, "v2-client.key"))
	client, err := os.ReadFile(filepath.Join(l.dir, "v2-client.key"))
	if err != nil {
		l.t.Fatal(err)
	}
	v2 := string(client)
	common := "dev-type tun\ntopology subnet\ndh none\nkeepalive 5 30\npersist-tun\nverb 3\nca " + l.dir + "/ca.pem\ncert " + l.dir + "/server.pem\nkey " + l.dir + "/server.key\nlocal " + vpnServer + "\n"
	password := "verify-client-cert none\nusername-as-common-name\nscript-security 2\nauth-user-pass-verify " + login + " via-file\n"
	l.file("static.key", static)
	l.serve("openvpn-udp", nil, "openvpn", "--config", l.file("udp.conf", common+password+"dev ovpn0\nproto udp\nport 1194\nserver 10.210.0.0 255.255.255.0\ntls-crypt "+l.dir+"/static.key\nreneg-sec 12\n"))
	l.serve("openvpn-tcp", nil, "openvpn", "--config", l.file("tcp.conf", common+"dev ovpn1\nproto tcp-server\nport 1195\nserver 10.214.0.0 255.255.255.0\ntls-auth "+l.dir+"/static.key 0\nauth SHA256\ndata-ciphers AES-256-CBC\ncipher AES-256-CBC\n"))
	l.serve("openvpn-v2", nil, "openvpn", "--config", l.file("v2.conf", common+password+"dev ovpn2\nproto udp\nport 1196\nserver 10.215.0.0 255.255.255.0\ntls-crypt-v2 "+l.dir+"/v2.key\ndata-ciphers CHACHA20-POLY1305\ncompress stub-v2\npush \"compress stub-v2\"\n"))
	return []vpnCase{
		{name: "openvpn, UDP, tls-crypt, a password", log: "openvpn-udp", long: true, wrong: true, server: Server{Protocol: OpenVPNProto, Address: vpnServer, Port: 1194, Username: "user", Password: vpnPass, OpenVPN: &OpenVPN{CA: l.ca, TLSCrypt: static, Name: "vpn.test"}}},
		{name: "openvpn, TCP, tls-auth, a certificate, CBC", log: "openvpn-tcp", server: Server{Protocol: OpenVPNProto, Address: vpnServer, Port: 1195, OpenVPN: &OpenVPN{TCP: true, CA: l.ca, Cert: l.user, Key: l.userKey, TLSAuth: static, KeyDirection: "1", Auth: "SHA256", Cipher: "AES-256-CBC"}}},
		{name: "openvpn, tls-crypt-v2, ChaCha20", log: "openvpn-v2", server: Server{Protocol: OpenVPNProto, Address: vpnServer, Port: 1196, Username: "user", Password: vpnPass, OpenVPN: &OpenVPN{CA: l.ca, TLSCryptV2: v2, Framing: "compress stub-v2"}}},
	}
}

func (l *vpnLab) ocserv() []vpnCase {
	users := filepath.Join(l.dir, "ocpasswd")
	c := exec.Command("ocpasswd", "-c", users, "-g", "Sales", "user")
	c.Stdin = strings.NewReader(vpnPass + "\n" + vpnPass + "\n")
	if out, err := c.CombinedOutput(); err != nil {
		l.t.Fatalf("ocpasswd: %v %s", err, out)
	}
	l.serve("ocserv", nil, "ocserv", "-f", "-d", "2", "-c", l.file("ocserv.conf", `auth = "plain[passwd=`+users+`]"
listen-host = `+vpnServer+`
tcp-port = 443
run-as-user = root
run-as-group = root
socket-file = `+l.dir+`/ocserv.sock
server-cert = `+l.dir+`/server.pem
server-key = `+l.dir+`/server.key
isolate-workers = false
max-clients = 16
max-same-clients = 0
keepalive = 20
dpd = 20
cookie-timeout = 60
rekey-time = 172800
rekey-method = ssl
use-occtl = false
pid-file = `+l.dir+`/ocserv.pid
device = ocs
default-domain = example.com
ipv4-network = 10.211.0.0
ipv4-netmask = 255.255.255.0
dns = 10.201.0.1
ping-leases = false
cisco-client-compat = true
dtls-legacy = false
`))
	tls := &TLS{ServerName: "vpn.test", Insecure: true}
	return []vpnCase{{name: "openconnect, a password", log: "ocserv", wrong: true, server: Server{Protocol: OpenConnectProto, Address: vpnServer, Port: 443, Username: "user", Password: vpnPass, TLS: tls}}}
}

func (l *vpnLab) strongswan() []vpnCase {
	l.file("/etc/ipsec.d/cacerts/test.pem", l.ca)
	l.file("/etc/ipsec.d/certs/server.pem", l.cert)
	l.file("/etc/ipsec.d/private/server.key", l.key)
	l.file("/etc/ipsec.secrets", ": RSA server.key\n%any psk@test : PSK \"shared secret\"\n10.200.0.2 %any : PSK \"shared secret\"\nuser : EAP \""+vpnPass+"\"\n")
	l.file("/etc/ipsec.conf", `config setup
	uniqueids=never
	charondebug="ike 2, knl 1, cfg 1, net 1, enc 0"
conn %default
	left=10.200.0.2
	right=%any
	auto=add
	dpdaction=clear
conn psk
	keyexchange=ikev2
	authby=secret
	leftid=10.200.0.2
	rightid=psk@test
	leftsubnet=10.201.0.0/16
	rightsourceip=10.212.0.0/24
	ike=aes256-sha256-modp2048!
	esp=aes128-sha256!
	lifetime=36s
	margintime=16s
	rekeyfuzz=0%
	ikelifetime=60s
conn eap
	left=10.200.0.3
	keyexchange=ikev2
	leftauth=pubkey
	leftcert=server.pem
	leftid=@vpn.test
	leftsendcert=always
	rightauth=eap-mschapv2
	eap_identity=%any
	rightid=user
	leftsubnet=10.201.0.0/16
	rightsourceip=10.216.0.0/24
	ike=aes256gcm16-prfsha256-curve25519!
	esp=aes256gcm16!
conn cert
	left=10.200.0.4
	keyexchange=ikev2
	leftauth=pubkey
	leftcert=server.pem
	leftid=@vpn.test
	leftsendcert=always
	rightauth=pubkey
	rightid=client.test
	leftsubnet=10.201.0.0/16
	rightsourceip=10.217.0.0/24
	ike=aes128-sha256-ecp256!
	esp=aes256-sha256!
conn l2tp
	keyexchange=ikev1
	authby=secret
	type=transport
	leftprotoport=17/1701
	rightprotoport=17/%any
	ike=aes256-sha1-modp2048!
	esp=aes256-sha1!
`)
	l.serve("strongswan", nil, "ipsec", "start", "--nofork")
	l.file("/etc/ppp/chap-secrets", "user * \""+vpnPass+"\" *\n")
	options := l.file("/etc/ppp/options.l2tp", "require-mschap-v2\nrefuse-pap\nrefuse-chap\nnoccp\nauth\nmtu 1280\nmru 1280\nms-dns 10.201.0.1\nlcp-echo-interval 5\nlcp-echo-failure 6\nnodefaultroute\ndebug\nlogfile "+l.dir+"/ppp.log\n")
	_ = os.MkdirAll("/var/run/xl2tpd", 0o755)
	l.serve("xl2tpd", nil, "xl2tpd", "-D", "-p", l.dir+"/xl2tpd.pid", "-C", l.dir+"/l2tp-control", "-c", l.file("xl2tpd.conf", `[global]
listen-addr = `+vpnServer+`
port = 1701
debug tunnel = yes
[lns default]
ip range = 10.213.0.10-10.213.0.20
local ip = 10.213.0.1
require chap = yes
refuse pap = yes
require authentication = yes
name = lns
pppoptfile = `+options+`
length bit = yes
`))
	return []vpnCase{
		{name: "ikev2, a shared key, new keys on the way", log: "strongswan", long: true, wrong: true, server: Server{Protocol: IKEv2Proto, Address: vpnServer, IPsec: &IPsec{PSK: "shared secret", LocalID: "psk@test"}}},
		{name: "ikev2, a name and a password", log: "strongswan", wrong: true, server: Server{Protocol: IKEv2Proto, Address: vpnServer3, Username: "user", Password: vpnPass, IPsec: &IPsec{CA: l.ca, RemoteID: "vpn.test"}}},
		{name: "ikev2, a certificate", log: "strongswan", server: Server{Protocol: IKEv2Proto, Address: vpnServer4, IPsec: &IPsec{CA: l.ca, RemoteID: "vpn.test", Cert: l.user, Key: l.userKey}}},
		{name: "l2tp", log: "strongswan", more: "xl2tpd", wrong: true, server: Server{Protocol: L2TPProto, Address: vpnServer, Username: "user", Password: vpnPass, IPsec: &IPsec{PSK: "shared secret"}}},
	}
}

type vpnCase struct {
	name, log, more string
	server          Server
	long            bool // the keys change while a page is loading
	wrong           bool // try a wrong password too
}

func (l *vpnLab) dialer(t *testing.T, s Server) uni.Outbound {
	t.Helper()
	o, err := s.Build(&uni.Direct{}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = o.Close() })
	return o
}

func through(o uni.Outbound, patience time.Duration) *http.Client {
	return &http.Client{Timeout: patience, Transport: &http.Transport{DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
		to, err := uni.ParseTarget(address)
		if err != nil {
			return nil, err
		}
		return o.DialTCP(ctx, to)
	}}}
}

func TestVPNs(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Geteuid() != 0 {
		t.Skip("this is for a machine of GitHub, not for a working computer")
	}
	l := &vpnLab{t: t, dir: t.TempDir(), logs: map[string]*bytes.Buffer{}}
	_ = os.Chmod(filepath.Dir(l.dir), 0o755)
	l.certificates()
	l.network()
	l.serve("site", []string{"VPN_SITE=1"}, os.Args[0], "-test.run=^TestVPNSite$")
	cases := append(append(l.openvpn(), l.ocserv()...), l.strongswan()...)
	time.Sleep(4 * time.Second)
	want := sha256.New()
	block := make([]byte, 64<<10)
	for i := range block {
		block[i] = byte(i * 7)
	}
	for range 128 {
		want.Write(block)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Cleanup(func() {
				if t.Failed() {
					time.Sleep(time.Second) // the last words are on their way
					t.Logf("%s:\n%s", c.log, l.log(c.log, 45))
					if c.more != "" {
						ppp, _ := os.ReadFile(l.dir + "/ppp.log")
						t.Logf("%s:\n%s\n%s", c.more, l.log(c.more, 25), ppp)
					}
				}
			})
			if c.wrong {
				bad := c.server
				if bad.Password != "" {
					bad.Password = "wrong"
				} else {
					x := *bad.IPsec
					x.PSK = "wrong"
					bad.IPsec = &x
				}
				ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
				_, err := l.dialer(t, bad).DialTCP(ctx, uni.NewTarget(vpnSite, 80))
				cancel()
				if no := new(ipnet.Refused); !errors.As(err, &no) {
					t.Errorf("a wrong password: %v", err)
				}
			}
			o := l.dialer(t, c.server)
			begun := time.Now()
			web := through(o, 40*time.Second)
			res, err := web.Get("http://" + vpnSite + "/bytes")
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("up after %v", time.Since(begun).Round(time.Millisecond))
			h := sha256.New()
			n, err := io.Copy(h, res.Body)
			_ = res.Body.Close()
			if err != nil || !bytes.Equal(h.Sum(nil), want.Sum(nil)) {
				t.Fatalf("%d bytes have come, %v", n, err)
			}
			t.Logf("8 MiB down, %.0f Mbit/s with the way there", float64(n)*8/1e6/time.Since(begun).Seconds())
			up := bytes.Repeat(block, 32)
			sum := sha256.Sum256(up)
			if res, err = web.Post("http://"+vpnSite+"/sum", "x/y", bytes.NewReader(up)); err != nil {
				t.Fatal("up: ", err)
			}
			got, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if string(got) != fmt.Sprintf("%x", sum) {
				t.Error("2 MiB up: something else has come")
			}
			at := uni.Target{IP: netip.MustParseAddr(vpnSite), Port: 7}
			pc, err := o.ListenUDP(t.Context(), at)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			for _, size := range []int{1, 1000, 1300, 3000} {
				p := bytes.Repeat([]byte{byte(size)}, size)
				b := make([]byte, 4096)
				back := false
				for range 3 {
					_, _ = pc.WriteTo(p, at)
					_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
					if n, from, err := pc.ReadFrom(b); err == nil && from == at && bytes.Equal(b[:n], p) {
						back = true
						break
					}
				}
				if !back {
					t.Errorf("UDP, %d bytes: nothing has come back", size)
				}
			}
			if !c.long {
				return
			}
			res, err = through(o, time.Minute).Get("http://" + vpnSite + "/slow")
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			text, err := io.ReadAll(res.Body)
			if lines := strings.Count(string(text), "\n"); err != nil || lines != 90 {
				t.Errorf("the connection did not live through new keys: %d lines, %v", lines, err)
			}
		})
	}
}
