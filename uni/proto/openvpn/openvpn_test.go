package openvpn

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/parewes/uniconnect-core/v2/uni"
)

func randomKey() *key2 {
	k := &key2{}
	_, _ = rand.Read(k[:])
	return k
}

func keyText(k *key2) string {
	return "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n" + hex.EncodeToString(k[:128]) + "\n" + hex.EncodeToString(k[128:]) + "\n-----END OpenVPN Static key V1-----\n"
}

func turned(k *key2) *key2 {
	t := &key2{}
	copy(t[:128], k[128:])
	copy(t[128:], k[:128])
	return t
}

func TestWrappers(t *testing.T) {
	k := randomKey()
	again, err := staticKey(keyText(k))
	if err != nil || *again != *k {
		t.Fatal(err)
	}
	hash, _ := digest("SHA256")
	for name, pair := range map[string][2]wrapper{
		"nothing":   {plainWrap{}, plainWrap{}},
		"tls-auth":  {&authWrap{hash: hash, out: k.hmac(1)[:32], in: k.hmac(0)[:32]}, &authWrap{hash: hash, out: k.hmac(0)[:32], in: k.hmac(1)[:32]}},
		"tls-crypt": {newCryptWrap(k), newCryptWrap(turned(k))},
	} {
		head, body := []byte{opControl << 3, 1, 2, 3, 4, 5, 6, 7, 8}, []byte("what TLS says")
		p := pair[0].seal(head, body)
		if got, ok := pair[1].open(p); !ok || !bytes.Equal(got, body) || !bytes.Equal(p[:headSize], head) {
			t.Fatalf("%s: %q", name, got)
		}
		if name == "nothing" {
			continue
		}
		if _, ok := pair[1].open(p); ok {
			t.Errorf("%s: the same packet is taken twice", name)
		}
		p = pair[0].seal(head, body)
		p[len(p)-1] ^= 1
		if _, ok := pair[1].open(p); ok {
			t.Errorf("%s: a changed packet is taken", name)
		}
	}
}

func TestData(t *testing.T) {
	for name := range known {
		for _, head := range [][]byte{{opData1<<3 | 2}, {opData2<<3 | 2, 0, 0, 7}} {
			k := randomKey()
			hash, _ := digest("SHA512")
			a, err := newDataKeys(2, name, hash, k)
			if err != nil {
				t.Fatal(name, err)
			}
			b, _ := newDataKeys(2, name, hash, turned(k))
			for _, size := range []int{1, 15, 16, 17, 1400} {
				p := make([]byte, size)
				_, _ = rand.Read(p)
				sealed, err := a.seal(head, p)
				if err != nil {
					t.Fatal(err)
				}
				keep := append(bytes.Clone(sealed), "what is after it"...)
				if got, ok := b.open(len(head), keep[:len(sealed)]); !ok || !bytes.Equal(got, p) {
					t.Fatalf("%s, %d bytes: %v", name, size, ok)
				}
				if _, ok := b.open(len(head), bytes.Clone(sealed)); ok {
					t.Errorf("%s: a packet is taken twice", name)
				}
				if sealed, _ = a.seal(head, p); true {
					sealed[len(sealed)-1] ^= 1
					if _, ok := b.open(len(head), sealed); ok {
						t.Errorf("%s: a changed packet is taken", name)
					}
				}
			}
		}
	}
}

func TestReply(t *testing.T) {
	s := &session{x: &client{c: Config{Ciphers: usualCiphers}}}
	if err := s.use(strings.Split("route-gateway 10.8.0.1,topology subnet,ping 10,ping-restart 60,ifconfig 10.8.0.2 255.255.255.0,ifconfig-ipv6 fd00::2/64 fd00::1,peer-id 258,cipher AES-128-GCM,protocol-flags cc-exit tls-ekm,tun-mtu 1300", ",")); err != nil {
		t.Fatal(err)
	}
	r := s.push
	if len(r.addresses) != 2 || r.addresses[0].String() != "10.8.0.2/32" || r.addresses[1].String() != "fd00::2/128" || r.peer != 258 || !r.exporter || r.cipher != "AES-128-GCM" ||
		r.ping.Seconds() != 10 || r.restart.Seconds() != 60 || r.mtu != 1300 || s.head != [4]byte{0, 0, 1, 2} {
		t.Errorf("%+v %v", r, s.head)
	}
	if err := s.use([]string{"cipher BF-CBC"}); err == nil {
		t.Error("a cipher that nobody has allowed")
	}
	if err := s.use([]string{"compress lz4-v2"}); err == nil {
		t.Error("compression is taken")
	}
	for _, how := range []string{"", "comp-lzo no", "compress", "compress stub-v2", "compress migrate"} {
		if err := s.use(strings.Split(how, ";")[:min(1, len(how))]); err != nil {
			t.Fatal(how, err)
		}
		for _, p := range []string{"E packet", "P begins like a sign", "x"} {
			if got := s.push.unframe(s.push.frame([]byte(p))); string(got) != p {
				t.Errorf("%s: %q", how, got)
			}
		}
	}
}

func TestBadConfigs(t *testing.T) {
	to := uni.NewTarget("vpn.example", 1194)
	for name, c := range map[string]Config{
		"nobody":               {},
		"no such cipher":       {Username: "u", Cipher: "BF-CBC"},
		"no such digest":       {Username: "u", Auth: "CRC32"},
		"not a key":            {Username: "u", TLSCrypt: "secret"},
		"a bad direction":      {Username: "u", TLSAuth: keyText(randomKey()), Direction: "2"},
		"a bad CA":             {Username: "u", CA: "x"},
		"a key without a pair": {Key: "x"},
		"compression":          {Username: "u", Framing: "compress lz4"},
	} {
		c.Server = to
		if _, err := New(c, &uni.Direct{}); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if _, err := New(Config{Server: to, Username: "u", Password: "p", TLSCrypt: keyText(randomKey()), Ciphers: []string{"?AES-256-GCM", "BF-CBC"}}, &uni.Direct{}); err != nil {
		t.Error(err)
	}
}
