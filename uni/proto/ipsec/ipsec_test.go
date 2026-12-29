package ipsec

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/parewes/uniconnect-core/v2/uni"
)

func unhex(s string) []byte { b, _ := hex.DecodeString(s); return b }

// The example of RFC 2759, 9.2, and of RFC 3079, 3.5.3.
func TestMSCHAP(t *testing.T) {
	m := &mschap{name: `OFFICE\User`, password: "clientPass"}
	copy(m.ours[:], unhex("21402324255E262A28295F2B3A337C7E"))
	r := m.respond(unhex("5B5D7C7D7B3F2F3E3C2C602132262628"))
	if len(r) != 49 || hex.EncodeToString(r[24:48]) != "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df" {
		t.Errorf("%x", r)
	}
	if err := m.check([]byte("S=407A5589115FD0D6209F510FE9C04566932CDA56 M=welcome")); err != nil {
		t.Error(err)
	}
	if m.check([]byte("S=407A5589115FD0D6209F510FE9C04566932CDA57")) == nil {
		t.Error("a server that does not know the password")
	}
	if k := m.key(); len(k) != 64 || hex.EncodeToString(k[16:32]) != "8b7cdc149b993a1ba118cb153f56dccb" { // what the server sends with
		t.Errorf("%x", k)
	}
}

func TestGroups(t *testing.T) {
	if !modp2048.ProbablyPrime(20) || modp2048.BitLen() != 2048 {
		t.Error("this is not the prime of group 14")
	}
	for _, g := range []uint16{groupX25519, groupP256, groupP384, groupMODP2048} {
		a, err := newExchange(g)
		if err != nil {
			t.Fatal(g, err)
		}
		b, _ := newExchange(g)
		x, err1 := a.finish(b.public)
		y, err2 := b.finish(a.public)
		if err1 != nil || err2 != nil || !bytes.Equal(x, y) || len(x) < 32 {
			t.Errorf("group %d: %v %v", g, err1, err2)
		}
		if _, err := a.finish([]byte{1}); err == nil {
			t.Errorf("group %d: a bad key is taken", g)
		}
	}
	if _, err := newExchange(2); err == nil {
		t.Error("a weak group")
	}
}

func TestPackets(t *testing.T) {
	for name, s := range map[string]suite{"GCM-256": {gcm: true, key: 32}, "GCM-128": {gcm: true, key: 16}, "CBC-256, SHA-256": {key: 32, check: sha256_128}, "CBC-128, SHA-1": {key: 16, check: sha1_96}} {
		keys := random(2 * s.size())
		a, err := newChild(s, keys, true, 1000, 2000)
		if err != nil {
			t.Fatal(name, err)
		}
		b, _ := newChild(s, keys, false, 2000, 1000)
		for _, size := range []int{0, 1, 13, 14, 15, 16, 1400} {
			p := make([]byte, size)
			_, _ = rand.Read(p)
			sealed, err := a.seal(nextIPv4, p)
			if err != nil {
				t.Fatal(err)
			}
			if next, got, ok := b.open(bytes.Clone(sealed)); !ok || next != nextIPv4 || !bytes.Equal(got, p) {
				t.Fatalf("%s, %d bytes: %v", name, size, ok)
			}
			if _, _, ok := b.open(bytes.Clone(sealed)); ok {
				t.Errorf("%s: a packet is taken twice", name)
			}
			sealed, _ = a.seal(nextIPv4, p)
			sealed[len(sealed)/2] ^= 1
			if _, _, ok := b.open(sealed); ok {
				t.Errorf("%s: a changed packet is taken", name)
			}
		}
	}
}

func TestProposals(t *testing.T) {
	list, err := readSA(appendSA(ikeProposals, nil))
	if err != nil || len(list) != 2 {
		t.Fatal(list, err)
	}
	c, err := pick(list, ikeProposals)
	if err != nil || !c.gcm || c.key != 32 || c.prf.key != 32 || c.group != groupX25519 {
		t.Errorf("%+v %v", c, err)
	}
	old := []proposal{{protoIKE, nil, []transform{{trENCR, encrCBC, 256}, {trPRF, 2, 0}, {trINTEG, 2, 0}, {trDH, groupMODP2048, 0}}}}
	if c, err = pick(old, ikeProposals); err != nil || c.gcm || c.check.icv != 12 || c.group != groupMODP2048 {
		t.Errorf("%+v %v", c, err)
	}
	for _, bad := range [][]proposal{
		{{protoIKE, nil, []transform{{trENCR, 3, 0}, {trPRF, 2, 0}, {trINTEG, 2, 0}, {trDH, groupMODP2048, 0}}}}, // 3DES
		{{protoIKE, nil, []transform{{trENCR, encrCBC, 256}, {trPRF, 2, 0}, {trINTEG, 2, 0}, {trDH, 2, 0}}}},     // a group of 1024 bits
		{{protoESP, nil, []transform{{trENCR, encrGCM16, 256}}}},
	} {
		if c, err := pick(bad, ikeProposals); err == nil {
			t.Errorf("taken: %+v", c)
		}
	}
	offers, err := readOffer(quickOffer(77))
	if err != nil || len(offers) != len(secondPhase) || quickPick(offers[1]) != &secondPhase[1] {
		t.Errorf("%+v %v", offers, err)
	}
}

// Messages of both sides of one session.
func TestMessages(t *testing.T) {
	for _, c := range []*chosen{{suite: suite{gcm: true, key: 32}, prf: sha256_128}, {suite: suite{key: 16, check: sha384_192}, prf: sha1_96}} {
		a, b := &ikeSA{began: true, spiI: [8]byte{1}, spiR: [8]byte{2}}, &ikeSA{spiI: [8]byte{1}, spiR: [8]byte{2}}
		seed, ni, nr := random(32), random(32), random(32)
		if err := a.keys(c, seed, ni, nr); err != nil {
			t.Fatal(err)
		}
		_ = b.keys(c, seed, ni, nr)
		p := a.message(exInform, 0, 5, []payload{{plNonce, []byte("hello")}, note(rekeySA, protoESP, []byte{1, 2, 3, 4}, []byte("x"))})
		m, protected, err := b.read(bytes.Clone(p))
		if err != nil || !protected || m.id != 5 || string(find(m.list, plNonce)) != "hello" || string(m.notified(rekeySA).data) != "x" {
			t.Fatalf("%+v %v", m, err)
		}
		if _, _, err := a.read(bytes.Clone(p)); err == nil {
			t.Error("our own message is taken for one of the server")
		}
		p[40] ^= 1
		if _, _, err := b.read(p); err == nil {
			t.Error("a changed message is taken")
		}
	}
	for n := range 60 { // whatever comes, nothing falls
		b := &ikeSA{began: true}
		_, _, _ = b.read(random(n))
		_, _ = readSA(random(n))
		_, _ = readOffer(random(n))
		_, _ = readPayloads(33, random(n))
	}
}

func TestBadConfigs(t *testing.T) {
	to := uni.NewTarget("vpn.example", 0)
	if _, err := New(Config{Server: to}, &uni.Direct{}); err == nil {
		t.Error("nobody has said who it is")
	}
	if _, err := New(Config{Server: to, PSK: "x", CA: "x"}, &uni.Direct{}); err == nil {
		t.Error("a bad CA")
	}
	if _, err := NewL2TP(L2TPConfig{Server: to, Username: "u"}, &uni.Direct{}); err == nil {
		t.Error("L2TP without IPsec")
	}
	o, err := New(Config{Server: to, Username: "u", Password: "p"}, &uni.Direct{})
	if err != nil {
		t.Fatal(err)
	}
	_ = o.Close()
	if _, err := o.DialTCP(context.Background(), to); err == nil {
		t.Error("it is closed")
	}
}
