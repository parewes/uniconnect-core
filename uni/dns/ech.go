package dns

import (
	"context"
	"crypto/x509"
	"errors"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// ECHQuestion asks for the record HTTPS of a name, which has the keys of ECH.
func ECHQuestion(name string) *mdns.Msg {
	return new(mdns.Msg).SetQuestion(mdns.Fqdn(name), mdns.TypeHTTPS)
}

// ECHKeys finds an ECHConfigList in the answer.
func ECHKeys(r *mdns.Msg) (list []byte, ttl time.Duration, err error) {
	if r.Rcode != mdns.RcodeSuccess {
		return nil, 0, errors.New("the DNS server says " + mdns.RcodeToString[r.Rcode])
	}
	for _, rr := range r.Answer {
		if h, ok := rr.(*mdns.HTTPS); ok {
			for _, v := range h.Value {
				if e, ok := v.(*mdns.SVCBECHConfig); ok && len(e.ECH) > 0 {
					return e.ECH, time.Duration(rr.Header().Ttl) * time.Second, nil
				}
			}
		}
	}
	return nil, 0, errors.New("the name has no keys of ECH in DNS")
}

// AskECH asks one server: "https://1.1.1.1/dns-query", "udp://1.1.1.1" and so on.
func AskECH(ctx context.Context, server, name string, via uni.Dialer, roots *x509.CertPool) ([]byte, time.Duration, error) {
	c, err := newClient(Server{URL: strings.TrimSpace(server)}, via, roots)
	if err != nil {
		return nil, 0, err
	}
	defer c.reset()
	r, err := c.exchange(ctx, ECHQuestion(name))
	if err != nil {
		return nil, 0, err
	}
	return ECHKeys(r)
}
