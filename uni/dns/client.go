package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// client asks one server. It may be used by many at once.
type client interface {
	exchange(ctx context.Context, q *mdns.Msg) (*mdns.Msg, error)
	// reset drops the connections: the next question opens new ones.
	reset()
}

const (
	idleTime  = 25 * time.Second // connections are kept this long: servers close them after 30 seconds or so
	udpResend = 1200 * time.Millisecond
	maxReply  = 65535
)

// place is where a server is and how to get there.
type place struct {
	via  uni.Dialer
	host string
	port uint16
	ips  []string // instead of asking for the address of host
}

func (p *place) targets() []uni.Target {
	if len(p.ips) == 0 {
		return []uni.Target{uni.NewTarget(p.host, p.port)}
	}
	out := make([]uni.Target, len(p.ips))
	for i, ip := range p.ips {
		out[i] = uni.NewTarget(ip, p.port)
	}
	return out
}

func (p *place) tcp(ctx context.Context) (net.Conn, error) {
	var errs []error
	for _, t := range p.targets() {
		c, err := p.via.DialTCP(ctx, t)
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

// newClient understands https://, tls://, tcp://, udp:// and a bare address (udp).
func newClient(s Server, via uni.Dialer, roots *x509.CertPool) (client, error) {
	link := s.URL
	if !strings.Contains(link, "://") {
		if strings.Count(link, ":") > 1 && !strings.HasPrefix(link, "[") { // a bare IPv6 address
			link = "[" + link + "]"
		}
		link = "udp://" + link
	}
	u, err := url.Parse(link)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("%q is not a DNS server", s.URL)
	}
	port, ok := map[string]uint16{"https": 443, "tls": 853, "tcp": 53, "udp": 53}[u.Scheme]
	if !ok {
		return nil, fmt.Errorf("DNS over %q is not supported (https, tls, tcp and udp are)", u.Scheme)
	}
	if u.Port() != "" {
		n, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("%q: bad port", s.URL)
		}
		port = uint16(n)
	}
	for _, ip := range s.IP {
		if uni.NewTarget(ip, 0).IsDomain() {
			return nil, fmt.Errorf("%s: %q is not an IP address", s.URL, ip)
		}
	}
	p := place{via: via, host: u.Hostname(), port: port, ips: s.IP}
	secure := &tls.Config{ServerName: p.host, RootCAs: roots, MinVersion: tls.VersionTLS12}
	switch u.Scheme {
	case "https":
		if u.Path == "" {
			u.Path = "/dns-query"
		}
		h := &httpsClient{place: p, link: u.String(), tls: secure}
		h.reset()
		return h, nil
	case "tls":
		secure.NextProtos = []string{"dot"}
		return &streamClient{place: p, tls: secure}, nil
	case "tcp":
		return &streamClient{place: p}, nil
	}
	return &udpClient{place: p, tcp: &streamClient{place: p}}, nil
}

// answers checks that r is about the question of q: the id alone is easy to guess.
func answers(q, r *mdns.Msg) bool {
	return r.Response && len(r.Question) == 1 && len(q.Question) == 1 && r.Question[0].Qtype == q.Question[0].Qtype &&
		r.Question[0].Qclass == q.Question[0].Qclass && strings.EqualFold(r.Question[0].Name, q.Question[0].Name)
}

var errOther = errors.New("the answer is to another question")

// ---------- HTTPS ----------

type httpsClient struct {
	place
	link string
	tls  *tls.Config

	mu sync.Mutex
	t  *http.Transport
}

func (h *httpsClient) reset() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.t != nil {
		h.t.CloseIdleConnections()
	}
	h.t = &http.Transport{ // everything goes to the place, whatever the address
		DialContext:         func(ctx context.Context, _, _ string) (net.Conn, error) { return h.place.tcp(ctx) },
		TLSClientConfig:     h.tls.Clone(),
		ForceAttemptHTTP2:   true,
		IdleConnTimeout:     idleTime,
		TLSHandshakeTimeout: serverTimeout,
	}
}

func (h *httpsClient) exchange(ctx context.Context, q *mdns.Msg) (*mdns.Msg, error) {
	q = q.Copy()
	id := q.Id
	q.Id = 0 // so that caches on the way see equal questions
	b, err := q.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.link, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	h.mu.Lock()
	t := h.t
	h.mu.Unlock()
	resp, err := t.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the DNS server answered %s", resp.Status)
	}
	if b, err = io.ReadAll(io.LimitReader(resp.Body, maxReply)); err != nil {
		return nil, err
	}
	r := &mdns.Msg{}
	if err := r.Unpack(b); err != nil {
		return nil, err
	}
	if !answers(q, r) {
		return nil, errOther
	}
	r.Id = id
	return r, nil
}

// ---------- TCP and TLS ----------

type streamClient struct {
	place
	tls *tls.Config // nil: plain TCP

	mu   sync.Mutex
	idle []idleConn
}

type idleConn struct {
	net.Conn
	since time.Time
}

func (s *streamClient) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.idle {
		_ = c.Close()
	}
	s.idle = nil
}

func (s *streamClient) reuse() net.Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.idle) > 0 {
		c := s.idle[len(s.idle)-1]
		s.idle = s.idle[:len(s.idle)-1]
		if time.Since(c.since) < idleTime {
			return c.Conn
		}
		_ = c.Close()
	}
	return nil
}

func (s *streamClient) keep(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fresh := s.idle[:0]
	for _, x := range s.idle {
		if time.Since(x.since) < idleTime {
			fresh = append(fresh, x)
		} else {
			_ = x.Close()
		}
	}
	s.idle = append(fresh, idleConn{c, time.Now()})
}

func (s *streamClient) dial(ctx context.Context) (net.Conn, error) {
	c, err := s.tcp(ctx)
	if err != nil || s.tls == nil {
		return c, err
	}
	t := tls.Client(c, s.tls)
	if err := t.HandshakeContext(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return t, nil
}

func (s *streamClient) exchange(ctx context.Context, q *mdns.Msg) (*mdns.Msg, error) {
	if c := s.reuse(); c != nil {
		if r, err := s.ask(ctx, c, q); err == nil {
			return r, nil
		} else if ctx.Err() != nil {
			return nil, err
		} // the server has closed it in the meantime: once more over a new one
	}
	c, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	return s.ask(ctx, c, q)
}

func (s *streamClient) ask(ctx context.Context, c net.Conn, q *mdns.Msg) (*mdns.Msg, error) {
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	r, err := askStream(c, q)
	if !stop() && err == nil {
		err = context.Cause(ctx) // the deadline may hit the next question
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	s.keep(c)
	return r, nil
}

func askStream(c net.Conn, q *mdns.Msg) (*mdns.Msg, error) {
	b, err := q.Pack()
	if err != nil {
		return nil, err
	}
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	b = make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, err
	}
	r := &mdns.Msg{}
	if err := r.Unpack(b); err != nil {
		return nil, err
	}
	if r.Id != q.Id || !answers(q, r) {
		return nil, errOther
	}
	return r, nil
}

// ---------- UDP ----------

// udpClient has one socket for all questions: through a server every new one costs a handshake.
type udpClient struct {
	place
	tcp *streamClient // for answers that do not fit

	mu   sync.Mutex
	sock *udpSocket
}

type udpSocket struct {
	pc      uni.PacketConn
	to      uni.Target
	mu      sync.Mutex
	waiting map[uint16]waiter
	last    time.Time
	err     error
}

type waiter struct {
	q  *mdns.Msg
	ch chan *mdns.Msg
}

func (u *udpClient) reset() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.sock != nil {
		_ = u.sock.pc.Close()
		u.sock = nil
	}
	u.tcp.reset()
}

func (u *udpClient) socket(ctx context.Context) (*udpSocket, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if s := u.sock; s != nil {
		s.mu.Lock()
		ok := s.err == nil && (len(s.waiting) > 0 || time.Since(s.last) < idleTime)
		s.mu.Unlock()
		if ok {
			return s, nil
		}
		_ = s.pc.Close()
		u.sock = nil
	}
	to := u.targets()[0]
	pc, err := u.via.ListenUDP(ctx, to)
	if err != nil {
		return nil, err
	}
	s := &udpSocket{pc: pc, to: to, waiting: map[uint16]waiter{}, last: time.Now()}
	u.sock = s
	go s.read()
	return s, nil
}

func (s *udpSocket) read() {
	b := make([]byte, maxReply)
	for {
		_ = s.pc.SetReadDeadline(time.Now().Add(idleTime))
		n, from, err := s.pc.ReadFrom(b)
		if err != nil {
			s.mu.Lock()
			var late net.Error
			if errors.As(err, &late) && late.Timeout() && (len(s.waiting) > 0 || time.Since(s.last) < idleTime) {
				s.mu.Unlock() // quiet, but somebody has just asked
				continue
			}
			s.err = err
			for id, w := range s.waiting {
				close(w.ch)
				delete(s.waiting, id)
			}
			s.mu.Unlock()
			_ = s.pc.Close()
			return
		}
		if s.to.IP.IsValid() && from.IP.IsValid() && from.IP != s.to.IP {
			continue
		}
		r := &mdns.Msg{}
		if r.Unpack(b[:n]) != nil {
			continue
		}
		s.mu.Lock()
		if w, ok := s.waiting[r.Id]; ok && answers(w.q, r) {
			delete(s.waiting, r.Id)
			w.ch <- r
		}
		s.mu.Unlock()
	}
}

func (s *udpSocket) ask(q *mdns.Msg) (id uint16, ch chan *mdns.Msg, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return 0, nil, s.err
	}
	for {
		id = uint16(rand.Uint32())
		if _, taken := s.waiting[id]; !taken {
			break
		}
	}
	ch = make(chan *mdns.Msg, 1)
	s.waiting[id] = waiter{q, ch}
	s.last = time.Now()
	return id, ch, nil
}

func (s *udpSocket) forget(id uint16) {
	s.mu.Lock()
	delete(s.waiting, id)
	s.mu.Unlock()
}

func (u *udpClient) exchange(ctx context.Context, q *mdns.Msg) (*mdns.Msg, error) {
	s, err := u.socket(ctx)
	if err != nil {
		return nil, err
	}
	q = q.Copy()
	own := q.Id
	id, ch, err := s.ask(q)
	if err != nil {
		return nil, err
	}
	defer s.forget(id)
	q.Id = id
	b, err := q.Pack()
	if err != nil {
		return nil, err
	}
	for {
		if _, err := s.pc.WriteTo(b, s.to); err != nil {
			return nil, err
		}
		again := time.NewTimer(udpResend)
		select {
		case r, ok := <-ch:
			again.Stop()
			if !ok {
				return nil, errors.New("the DNS socket was closed")
			}
			if r.Truncated {
				if full, err := u.tcp.exchange(ctx, q); err == nil {
					r = full
				}
			}
			r.Id = own
			return r, nil
		case <-ctx.Done():
			again.Stop()
			return nil, context.Cause(ctx)
		case <-again.C: // lost on the way
		}
	}
}
