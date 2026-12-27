package adaptive

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/quicx"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
)

// Prober opens links the way a browser does: with the ClientHello of Chrome, big keys and all. direct has to go past the
// servers and the TUN, or it would check something else.
type Prober struct {
	Direct uni.Dialer
	// Lookup finds the addresses; nil: Direct does it.
	Lookup  func(ctx context.Context, host string) ([]netip.Addr, error)
	RootCAs *x509.CertPool
}

// enough is how much of a page is read: some boxes let a connection begin and freeze it after 16 KB or so.
const enough = 48 << 10

func localPort(c any) uint16 {
	if a, ok := c.(interface{ LocalAddr() net.Addr }); ok {
		switch a := a.LocalAddr().(type) {
		case *net.TCPAddr:
			return uint16(a.Port)
		case *net.UDPAddr:
			return uint16(a.Port)
		}
	}
	return 0
}

// linger says how long the system goes on after Close: 0 not at all, -1 as usual.
func linger(c any, seconds int) {
	for {
		if x, ok := c.(interface{ SetLinger(int) error }); ok {
			_ = x.SetLinger(seconds)
			return
		}
		w, ok := c.(interface{ Upstream() any })
		if !ok {
			return
		}
		c = w.Upstream()
	}
}

// Try opens a link; see Env.
func (p *Prober) Try(ctx context.Context, part, link string, test func(network string, port uint16)) error {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("%q is not a link to check", link)
	}
	port := uint16(443)
	if s := u.Port(); s != "" {
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil {
			return err
		}
		port = uint16(n)
	}
	to := []uni.Target{uni.NewTarget(u.Hostname(), port)}
	if p.Lookup != nil && to[0].IsDomain() {
		list, err := p.Lookup(ctx, u.Hostname())
		if err != nil {
			return err
		}
		if len(list) == 0 {
			return errors.New("it has no address")
		}
		slices.SortStableFunc(list, func(a, b netip.Addr) int { return a.BitLen() - b.BitLen() }) // IPv4 is everywhere
		to = to[:0]
		for _, a := range list[:min(len(list), 3)] {
			to = append(to, uni.Target{IP: a, Port: port})
		}
	}
	if part == Quic {
		return p.quic(ctx, u.Hostname(), to[0], test)
	}
	var c net.Conn
	for _, t := range to {
		if c, err = p.Direct.DialTCP(ctx, t); err == nil || ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		return err
	}
	defer c.Close()
	linger(c, 0) // whoever closes it after a failure: the system must not go on sending what does not get through
	local := localPort(c)
	if local == 0 {
		return errors.New("the connection has no local port")
	}
	test("tcp", local)
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	t, err := (&tlsx.Config{ServerName: u.Hostname(), Fingerprint: "chrome", RootCAs: p.RootCAs, HTTP1: true}).Client(ctx, c)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "*/*")
	req.Close = true
	if err := req.Write(t); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(t), req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, enough)); err != nil && n < enough {
		return fmt.Errorf("it stops after %d bytes: %w", n, err)
	}
	linger(c, -1)
	return nil
}

func (p *Prober) quic(ctx context.Context, host string, to uni.Target, test func(string, uint16)) error {
	pc, err := p.Direct.ListenUDP(ctx, to)
	if err != nil {
		return err
	}
	local := localPort(pc)
	if local == 0 {
		_ = pc.Close()
		return errors.New("the socket has no local port")
	}
	test("udp", local)
	c, err := quicx.Dial(ctx, pc, to, &tls.Config{ServerName: host, NextProtos: []string{"h3"}, RootCAs: p.RootCAs, MinVersion: tls.VersionTLS13}, quicx.Options{Chrome: true})
	if err != nil {
		return err
	}
	return c.Close()
}
