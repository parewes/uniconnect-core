package native

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/parewes/uniconnect-core/v2/uni/route"
)

func TestSourceList(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("geosite-x.json", `{"version": 2, "rules": [
		{"domain": ["only.example"], "domain_suffix": ["below.example", ".under.example"], "domain_keyword": "word", "domain_regex": ["^r[0-9]+\\."]},
		{"ip_cidr": ["10.0.0.0/8", "10.1.0.0/16", "192.0.2.5", "2001:db8::/32"]}]}`)
	write("geosite-bad.srs", "SRS\x01nonsense")
	open := openSets(dir)
	s, err := open("geosite:x")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"only.example": true, "x.only.example": false, "below.example": true, "a.b.below.example": true, "notbelow.example": false,
		"under.example": false, "a.under.example": true, "swordfish.example": true, "r12.example": true, "r.example": false} {
		if s.Match(name, netip.Addr{}) != want {
			t.Errorf("%s: not %v", name, want)
		}
	}
	for ip, want := range map[string]bool{"10.0.0.0": true, "10.255.255.255": true, "11.0.0.0": false, "9.255.255.255": false, "192.0.2.5": true, "192.0.2.6": false,
		"2001:db8::1": true, "2001:db9::": false} {
		if s.Match("", netip.MustParseAddr(ip)) != want {
			t.Errorf("%s: not %v", ip, want)
		}
	}
	if _, err := open("geosite:none"); !errors.Is(err, route.ErrNoSet) {
		t.Error(err)
	}
	for _, name := range []string{"geosite:bad", "../x", `a\b`} {
		if _, err := open(name); err == nil || errors.Is(err, route.ErrNoSet) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzSRS(f *testing.F) {
	f.Add([]byte("SRS\x01"))
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := parseSRS(b)
		if err == nil {
			l.Match("www.example.com", netip.Addr{})
			l.Match("", netip.MustParseAddr("192.0.2.1"))
		}
	})
}
