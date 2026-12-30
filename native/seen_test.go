package native

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/parewes/uniconnect-core/v2/uni/route"
)

func answerOf(name string, ttl uint32, ips ...string) (q, r *mdns.Msg) {
	q = question(name, mdns.TypeA)
	r = (&mdns.Msg{}).SetReply(q)
	r.Answer = append(r.Answer, &mdns.CNAME{Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: ttl}, Target: "edge.cdn.example."})
	for _, s := range ips {
		h := mdns.RR_Header{Name: "edge.cdn.example.", Class: mdns.ClassINET, Ttl: ttl}
		if ip := netip.MustParseAddr(s); ip.Is4() {
			h.Rrtype = mdns.TypeA
			r.Answer = append(r.Answer, &mdns.A{Hdr: h, A: ip.AsSlice()})
		} else {
			h.Rrtype = mdns.TypeAAAA
			r.Answer = append(r.Answer, &mdns.AAAA{Hdr: h, AAAA: ip.AsSlice()})
		}
	}
	return
}

// A connection that does not say its site is known by the address our DNS has given out for it.
func TestSeenNames(t *testing.T) {
	config := strings.Replace(desktop(`, {"domain_suffix": ["set.example"], "outbound": "rt-set", "name": "the set"}, {"process_path_regex": ["(?i)browser\\.exe$"], "outbound": "direct"}`, "", ""),
		`"strategy": "ipv4_only"`, `"strategy": "ipv4_only", "reverse_mapping": true`, 1)
	c, s := ordered_(t, config)
	now := time.Now()
	c.seen.put2(answerOf("api.set.example", 30, "198.51.100.10", "2001:db8::10"))
	c.seen.put2(answerOf("www.set.example", 30, "198.51.100.20"))
	c.seen.put2(answerOf("other.example", 30, "198.51.100.20")) // a shared CDN
	browser := `C:\Browser.exe`
	for _, x := range []struct {
		network, ip, domain, want string
	}{
		{"udp", "198.51.100.10", "", "rt-set"}, {"tcp", "2001:db8::10", "", "rt-set"},
		{"tcp", "198.51.100.20", "", "direct"},                  // both names have this address: a rule for one of them does not take it
		{"tcp", "198.51.100.10", "unrelated.example", "direct"}, // the connection itself knows better
		{"tcp", "198.51.100.99", "", "direct"},
	} {
		v := s.policy.decide(t.Context(), s, &asked{Conn: route.Conn{Network: x.network, IP: netip.MustParseAddr(x.ip), Domain: x.domain, Port: 5000, Path: browser}})
		if v.Route != x.want {
			t.Errorf("%+v goes to %s (%s)", x, v.Route, v.Decision)
		}
	}
	if v := s.policy.decide(t.Context(), s, &asked{Conn: route.Conn{Network: "udp", IP: netip.MustParseAddr("198.51.100.10"), Port: 5000}}); v.Rule != "the set" || !strings.Contains(v.By, "api.set.example") {
		t.Errorf("the reason does not name the site: %s", v.Decision)
	}
	if got := c.seen.names(netip.MustParseAddr("198.51.100.10"), now.Add(time.Hour)); got != nil {
		t.Errorf("an old answer is still used: %v", got)
	}
	// without the option nothing changes
	c2, s2 := ordered_(t, desktop(`, {"domain_suffix": ["set.example"], "outbound": "rt-set"}`, "", ""))
	c2.seen.put2(answerOf("api.set.example", 30, "198.51.100.10"))
	if v := s2.policy.decide(t.Context(), s2, &asked{Conn: route.Conn{Network: "udp", IP: netip.MustParseAddr("198.51.100.10"), Port: 5000}}); v.Route != "proxy" {
		t.Errorf("the option is off, but the name was used: %s", v.Decision)
	}
}

func (n *seen) put2(q, r *mdns.Msg) { n.put(q, r, time.Now()) }

// The memory is limited, whatever a program asks for.
func TestSeenLimits(t *testing.T) {
	var n seen
	now := time.Now()
	for i := range seenMost + 500 {
		q, r := answerOf(fmt.Sprintf("n%d.example", i), 1, fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255))
		n.put(q, r, now)
	}
	if len(n.by) > seenMost {
		t.Errorf("%d addresses", len(n.by))
	}
	for i := range 40 {
		q, r := answerOf(fmt.Sprintf("s%d.example", i), 1, "203.0.113.5")
		n.put(q, r, now)
	}
	if list := n.by[netip.MustParseAddr("203.0.113.5")]; len(list) > seenNames+1 || n.names(netip.MustParseAddr("203.0.113.5"), now) != nil {
		t.Errorf("an address of a big CDN: %d names", len(list))
	}
}
