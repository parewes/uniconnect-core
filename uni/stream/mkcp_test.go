package stream

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestKCPMasks(t *testing.T) {
	for _, m := range []KCPMask{{}, {Value: "password"}, {Header: "dns", Value: "example.com"}, {Header: "dns"}, {Header: "dtls"}, {Header: "srtp"}, {Header: "utp"}, {Header: "wechat"}, {Header: "wireguard"}} {
		x, err := m.mask()
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range []int{0, 1, 5, 16, 1350} {
			p := make([]byte, n)
			_, _ = rand.Read(p)
			sealed := x.seal(p)
			if got := x.open(bytes.Clone(sealed)); got == nil || !bytes.Equal(got, p) {
				t.Errorf("%+v: %d bytes do not come back", m, n)
			}
			if m.Header == "" {
				sealed[len(sealed)-1] ^= 1
				if x.open(sealed) != nil {
					t.Errorf("%+v: a broken packet is accepted", m)
				}
			}
		}
		if m.Header != "" && x.open([]byte{1, 2, 3}) != nil {
			t.Errorf("%+v: a short packet is accepted", m)
		}
	}
	if _, err := (KCPMask{Header: "other"}).mask(); err == nil {
		t.Error("an unknown header is accepted")
	}
}
