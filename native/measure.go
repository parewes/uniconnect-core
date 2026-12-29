package native

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// Delays are easy to mix up: the time to the server of a VPN, the time to a site through it, the time of a handshake. Here
// every number says what it is, of what and how it was measured, and what could not be measured is not there.

// Times are of one kind of measuring, in milliseconds.
type Times struct {
	Median float64 `json:"median"`
	Best   float64 `json:"best"`
	Worst  float64 `json:"worst"`
	Spread float64 `json:"spread"` // between neighbouring attempts, on average: what is called jitter
	Count  int     `json:"count"`
}

// Measured says how long it takes to get to a server and through it.
type Measured struct {
	Way      string    `json:"way"`  // what was asked for: a server, a group, "direct"
	Leaf     string    `json:"leaf"` // the server it went through
	Protocol string    `json:"protocol,omitempty"`
	Server   string    `json:"server,omitempty"` // its address
	Link     string    `json:"link"`
	At       time.Time `json:"at"`
	Attempts int       `json:"attempts"`
	Failures int       `json:"failures"`
	Error    string    `json:"error,omitempty"` // of the last attempt that failed

	// ServerConnect is the opening of a TCP connection to the server itself, past the VPN: one round trip. A server that is
	// reached by UDP has none.
	ServerConnect *Times `json:"server_connect,omitempty"`
	// ServerNote says why there is no ServerConnect.
	ServerNote string `json:"server_note,omitempty"`
	// Open is the way to the site through the server, until bytes can be sent. Many protocols do not wait for the site here.
	Open *Times `json:"open,omitempty"`
	// TLS is the handshake with the site through the server.
	TLS *Times `json:"tls,omitempty"`
	// Answer is one round trip to the site and back over a connection that is open already: that is what a game or a page feels.
	Answer *Times `json:"answer,omitempty"`
	// Total is everything together, from nothing to the answer.
	Total *Times `json:"total,omitempty"`
}

func timesOf(list []time.Duration) *Times {
	if len(list) == 0 {
		return nil
	}
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	t := &Times{Count: len(list)}
	var jumps time.Duration
	for i := 1; i < len(list); i++ {
		jumps += (list[i] - list[i-1]).Abs()
	}
	if len(list) > 1 {
		t.Spread = ms(jumps / time.Duration(len(list)-1))
	}
	sorted := slices.Sorted(slices.Values(list))
	t.Best, t.Worst = ms(sorted[0]), ms(sorted[len(sorted)-1])
	if m := len(sorted) / 2; len(sorted)%2 == 1 {
		t.Median = ms(sorted[m])
	} else {
		t.Median = ms((sorted[m-1] + sorted[m]) / 2)
	}
	return t
}

const (
	mostMeasures  = 20
	betweenTimes  = 100 * time.Millisecond
	usualMeasures = 3
)

var errNoWay = errors.New("there is no such server or group")

// Measure goes through a server or a group to a link and tells what takes how long. Other connections are not touched.
func (c *Core) Measure(ctx context.Context, way, link string, count int, timeout time.Duration) (*Measured, error) {
	s := c.state.Load()
	n := s.nodes[way]
	if n == nil {
		if err := s.f.left[way]; err != nil {
			return nil, err
		}
		return nil, errNoWay
	}
	if link == "" {
		link = defaultProbe
	}
	if count <= 0 {
		count = usualMeasures
	}
	count = min(count, mostMeasures)
	if timeout <= 0 {
		timeout = probeTimeout
	}
	m := &Measured{Way: way, Link: link, At: time.Now(), Attempts: count}
	if _, err := http.NewRequest(http.MethodHead, link, nil); err != nil {
		return nil, err
	}
	leaf := n
	for leaf.group != nil {
		leaf = leaf.group.now()
	}
	m.Leaf, m.Protocol = leaf.id, leaf.kind
	var server, open, hello, answer, total []time.Duration
	for i := range count {
		if i > 0 && !pause(ctx, betweenTimes) {
			break
		}
		x, err := c.once(ctx, n, link, timeout)
		if err != nil {
			m.Failures++
			m.Error = err.Error()
			continue
		}
		open, total = append(open, x.open), append(total, x.total)
		if x.tls > 0 {
			hello = append(hello, x.tls)
		}
		if x.answer > 0 {
			answer = append(answer, x.answer)
		}
	}
	switch {
	case leaf == c.direct || leaf.kind == "balancer":
	case leaf.packets:
		m.Server, m.ServerNote = leaf.at.String(), "the server is reached by UDP: there is no connection to time"
	default:
		m.Server = leaf.at.String()
		for i := range count {
			if i > 0 && !pause(ctx, betweenTimes) {
				break
			}
			d, err := c.connect(ctx, leaf.at, timeout)
			if err != nil {
				m.ServerNote = err.Error()
				break
			}
			server = append(server, d)
		}
	}
	m.ServerConnect, m.Open, m.TLS, m.Answer, m.Total = timesOf(server), timesOf(open), timesOf(hello), timesOf(answer), timesOf(total)
	return m, ctx.Err()
}

// connect times the opening of a connection to an address. The name is found first: that is not a part of it.
func (c *Core) connect(ctx context.Context, to uni.Target, timeout time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	list, err := c.out.find(ctx, to)
	if err != nil {
		return 0, err
	}
	begin := time.Now()
	conn, err := c.out.DialTCP(ctx, uni.Target{IP: list[0], Port: to.Port})
	if err != nil {
		return 0, err
	}
	d := time.Since(begin)
	_ = conn.Close()
	return max(d, 1), nil
}

type onceTimes struct{ open, tls, answer, total time.Duration }

// once opens the link twice over one connection: the second time only the way there and back is left.
func (c *Core) once(ctx context.Context, n *node, link string, timeout time.Duration) (x onceTimes, err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var hello time.Time
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() { hello = time.Now() },
		TLSHandshakeDone:  func(tls.ConnectionState, error) { x.tls = time.Since(hello) },
	}
	t := &http.Transport{MaxIdleConnsPerHost: 1, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		to, err := uni.ParseTarget(addr)
		if err != nil {
			return nil, err
		}
		begin := time.Now()
		conn, err := n.DialTCP(ctx, to)
		x.open = max(time.Since(begin), 1)
		return conn, err
	}}
	defer t.CloseIdleConnections()
	ask := func(ctx context.Context) (bool, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, link, nil)
		if err != nil {
			return false, err
		}
		resp, err := t.RoundTrip(req)
		if err != nil {
			return false, err
		}
		_ = resp.Body.Close()
		return !resp.Close, nil
	}
	begin := time.Now()
	again, err := ask(httptrace.WithClientTrace(ctx, trace))
	x.total = max(time.Since(begin), 1)
	if err != nil || !again {
		return x, err
	}
	reused := false
	begin = time.Now()
	_, err = ask(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}))
	if err == nil && reused { // otherwise it would be something else
		x.answer = max(time.Since(begin), 1)
	}
	return x, nil
}
