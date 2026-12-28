package stream

// XHTTP (SplitHTTP) client. The protocol is by RPRX and the authors of Xray-core; names of the options, defaults and the
// layout of requests follow transport/internet/splithttp (MPL-2.0).

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apernet/quic-go/http3"
	"golang.org/x/net/http2/hpack"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/browser"
	"github.com/parewes/uniconnect-core/v2/uni/quicx"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
)

// XHTTP has the options of xhttpSettings (with "extra" merged in). Path, host and headers are those of Config.
type XHTTP struct {
	Mode                 string     `json:"mode"` // auto | packet-up | stream-up | stream-one
	XPaddingBytes        Range      `json:"xPaddingBytes"`
	XPaddingObfsMode     bool       `json:"xPaddingObfsMode"`
	XPaddingKey          string     `json:"xPaddingKey"`
	XPaddingHeader       string     `json:"xPaddingHeader"`
	XPaddingPlacement    string     `json:"xPaddingPlacement"`
	XPaddingMethod       string     `json:"xPaddingMethod"`
	UplinkHTTPMethod     string     `json:"uplinkHTTPMethod"`
	SessionIDPlacement   string     `json:"sessionIDPlacement"`
	SessionIDKey         string     `json:"sessionIDKey"`
	SessionIDTable       string     `json:"sessionIDTable"`
	SessionIDLength      Range      `json:"sessionIDLength"`
	SeqPlacement         string     `json:"seqPlacement"`
	SeqKey               string     `json:"seqKey"`
	UplinkDataPlacement  string     `json:"uplinkDataPlacement"`
	UplinkDataKey        string     `json:"uplinkDataKey"`
	UplinkChunkSize      Range      `json:"uplinkChunkSize"`
	NoGRPCHeader         bool       `json:"noGRPCHeader"`
	ScMaxEachPostBytes   Range      `json:"scMaxEachPostBytes"`
	ScMinPostsIntervalMs Range      `json:"scMinPostsIntervalMs"`
	Xmux                 Reuse      `json:"xmux"`
	Download             *Config    `json:"-"` // a different way for the downlink
	DownloadServer       uni.Target `json:"-"`
}

// Reuse limits how connections are shared (XMUX).
type Reuse struct {
	MaxConcurrency   Range `json:"maxConcurrency"`
	MaxConnections   Range `json:"maxConnections"`
	CMaxReuseTimes   Range `json:"cMaxReuseTimes"`
	HMaxRequestTimes Range `json:"hMaxRequestTimes"`
	HMaxReusableSecs Range `json:"hMaxReusableSecs"`
	HKeepAlivePeriod int   `json:"hKeepAlivePeriod"`
}

const (
	inPath        = "path"
	inQuery       = "query"
	inHeader      = "header"
	inCookie      = "cookie"
	inBody        = "body"
	inAuto        = "auto"
	inHeaderQuery = "queryInHeader"
)

var sessionTables = map[string]string{
	"ALPHABET": "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "alphabet": "abcdefghijklmnopqrstuvwxyz",
	"Alphabet": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"BASE36":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ", "base36": "0123456789abcdefghijklmnopqrstuvwxyz",
	"Base62": base62, "HEX": "0123456789ABCDEF", "hex": "0123456789abcdef", "number": "0123456789",
}

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func oneOf(what, v string, allowed ...string) error {
	if slices.Contains(allowed, v) {
		return nil
	}
	return fmt.Errorf("xhttp: unsupported %s %q", what, v)
}

func set(v *string, def string) {
	if *v == "" {
		*v = def
	}
}

// normalize fills in the defaults and checks the rest.
func (o *XHTTP) normalize() error {
	set(&o.Mode, "auto")
	set(&o.XPaddingKey, "x_padding")
	set(&o.XPaddingHeader, "X-Padding")
	set(&o.XPaddingPlacement, inHeaderQuery)
	set(&o.XPaddingMethod, "repeat-x")
	set(&o.UplinkHTTPMethod, http.MethodPost)
	o.UplinkHTTPMethod = strings.ToUpper(o.UplinkHTTPMethod)
	set(&o.SessionIDPlacement, inPath)
	set(&o.SeqPlacement, inPath)
	set(&o.UplinkDataPlacement, inAuto)
	keys := func(place string, key *string, header, other string) {
		if place == inHeader {
			set(key, header)
		} else {
			set(key, other)
		}
	}
	keys(o.SessionIDPlacement, &o.SessionIDKey, "X-Session", "x_session")
	keys(o.SeqPlacement, &o.SeqKey, "X-Seq", "x_seq")
	keys(o.UplinkDataPlacement, &o.UplinkDataKey, "X-Data", "x_data")
	if t, ok := sessionTables[o.SessionIDTable]; ok {
		o.SessionIDTable = t
	}
	if o.Xmux == (Reuse{}) {
		o.Xmux = Reuse{MaxConnections: Range{3, 3}, HMaxRequestTimes: Range{600, 900}, HMaxReusableSecs: Range{1800, 3000}}
	}
	err := errors.Join(
		oneOf("mode", o.Mode, "auto", "packet-up", "stream-up", "stream-one"),
		oneOf("xPaddingPlacement", o.XPaddingPlacement, inCookie, inHeader, inQuery, inHeaderQuery),
		oneOf("xPaddingMethod", o.XPaddingMethod, "repeat-x", "tokenish"),
		oneOf("sessionIDPlacement", o.SessionIDPlacement, inPath, inCookie, inHeader, inQuery),
		oneOf("seqPlacement", o.SeqPlacement, inPath, inCookie, inHeader, inQuery),
		oneOf("uplinkDataPlacement", o.UplinkDataPlacement, inAuto, inBody, inCookie, inHeader))
	switch {
	case err != nil:
		return err
	case (o.UplinkDataPlacement == inCookie || o.UplinkDataPlacement == inHeader || o.UplinkHTTPMethod == http.MethodGet) && o.Mode != "packet-up":
		return errors.New("xhttp: this placement of the data and the GET method need the packet-up mode")
	case o.SessionIDTable != "" && o.SessionIDLength.From <= 0:
		return errors.New("xhttp: sessionIDLength must be positive")
	case o.ScMaxEachPostBytes.From < 0 || o.ScMaxEachPostBytes.To > 0 && o.ScMaxEachPostBytes.From == 0:
		return errors.New("xhttp: scMaxEachPostBytes must be positive")
	case o.Xmux.MaxConnections.To > 0 && o.Xmux.MaxConcurrency.To > 0:
		return errors.New("xhttp: maxConnections and maxConcurrency exclude each other")
	case o.Download != nil && o.Mode == "stream-one":
		return errors.New("xhttp: a separate downlink does not work in the stream-one mode")
	}
	return nil
}

// ---------- connections ----------

// xclient is one HTTP connection (for HTTP/1.1, a few of them) with the limits of XMUX.
type xclient struct {
	rt      http.RoundTripper
	alive   func() bool
	stop    func()
	running int
	uses    int // connections it may still take, -1: any number
	left    int // requests it may still make
	until   time.Time
	retired bool
}

type xhttp struct {
	s    *Stream
	o    XHTTP
	base url.URL
	h3   bool
	down *xhttp // where the downlink goes; usually the same

	mu          sync.Mutex // guards clients and their counters
	clients     []*xclient
	connections int
	concurrency int
	closed      bool
	dialing     sync.Mutex // one new connection at a time
}

func newXHTTP(s *Stream) (*xhttp, error) {
	x := &xhttp{s: s}
	if s.cfg.XHTTP != nil {
		x.o = *s.cfg.XHTTP
	}
	if err := x.o.normalize(); err != nil {
		return nil, err
	}
	if t := s.cfg.TLS; t != nil && len(t.ALPN) == 1 && t.ALPN[0] == http3.NextProtoH3 {
		if t.Reality != nil {
			return nil, errors.New("REALITY does not work over QUIC")
		}
		x.h3 = true
	}
	path, query, _ := strings.Cut(cleanPath(s.cfg.Path), "?")
	if (x.o.SessionIDPlacement == inPath || x.o.SeqPlacement == inPath) && !strings.HasSuffix(path, "/") {
		path += "/"
	}
	x.base = url.URL{Scheme: s.scheme(), Host: s.host(), Path: path, RawQuery: query}
	x.connections, x.concurrency = x.o.Xmux.MaxConnections.pick(), x.o.Xmux.MaxConcurrency.pick()
	x.down = x
	if d := x.o.Download; d != nil {
		c := *d
		c.Type = "xhttp"
		ds, err := New(c, s.via, x.o.DownloadServer)
		if err != nil {
			return nil, fmt.Errorf("downlink: %w", err)
		}
		x.down = ds.x
	}
	return x, nil
}

func (x *xhttp) close() {
	if x.down != x {
		x.down.close()
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.closed = true
	for _, c := range x.clients {
		c.stop()
	}
	x.clients = nil
}

// pick finds a connection that may take one more, or says that a new one is needed. Under mu.
func (x *xhttp) pick() *xclient {
	x.clients = slices.DeleteFunc(x.clients, func(c *xclient) bool {
		if c.alive() && c.uses != 0 && c.left > 0 && (c.until.IsZero() || time.Now().Before(c.until)) {
			return false
		}
		c.retired = true
		if c.running <= 0 {
			c.stop()
		}
		return true
	})
	if len(x.clients) == 0 || x.connections > 0 && len(x.clients) < x.connections {
		return nil
	}
	free := x.clients
	if x.concurrency > 0 {
		free = nil
		for _, c := range x.clients {
			if c.running < x.concurrency {
				free = append(free, c)
			}
		}
		if len(free) == 0 {
			return nil
		}
	}
	return free[mrand.IntN(len(free))]
}

// client returns a connection with running already counted; release gives it back.
func (x *xhttp) client(ctx context.Context, requests int) (*xclient, error) {
	take := func() (*xclient, error) {
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.closed {
			return nil, net.ErrClosed
		}
		c := x.pick()
		if c != nil {
			if c.uses > 0 {
				c.uses--
			}
			c.running++
			c.left -= requests
		}
		return c, nil
	}
	if c, err := take(); c != nil || err != nil {
		return c, err
	}
	x.dialing.Lock()
	defer x.dialing.Unlock()
	if c, err := take(); c != nil || err != nil { // somebody has just made one
		return c, err
	}
	c, err := x.connect(ctx)
	if err != nil {
		return nil, err
	}
	c.uses, c.left, c.running = -1, math.MaxInt, 1
	if n := x.o.Xmux.CMaxReuseTimes.pick(); n > 0 {
		c.uses = n - 1
	}
	if n := x.o.Xmux.HMaxRequestTimes.pick(); n > 0 {
		c.left = n
	}
	c.left -= requests
	if n := x.o.Xmux.HMaxReusableSecs.pick(); n > 0 {
		c.until = time.Now().Add(time.Duration(n) * time.Second)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		c.stop()
		return nil, net.ErrClosed
	}
	x.clients = append(x.clients, c)
	return c, nil
}

func (x *xhttp) release(c *xclient) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if c.running--; c.retired && c.running <= 0 {
		c.stop()
	}
}

// connect dials and lets the server choose between HTTP/2 and HTTP/1.1.
func (x *xhttp) connect(ctx context.Context) (*xclient, error) {
	if x.h3 {
		return x.connectQUIC(ctx)
	}
	conn, err := x.s.connect(ctx)
	if err != nil {
		return nil, err
	}
	t, secure := conn.(tlsx.Conn)
	if secure && (t.Protocol() == "h2" || x.s.cfg.TLS.Reality != nil) {
		keep := chromeKeepAlive
		if p := x.o.Xmux.HKeepAlivePeriod; p != 0 {
			keep = max(0, time.Duration(p)*time.Second)
		}
		cc, err := newH2Transport(keep).NewClientConn(conn)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return &xclient{rt: cc, alive: cc.CanTakeNewRequest, stop: func() { _ = cc.Close() }}, nil
	}
	first := make(chan net.Conn, 1) // the connection that is already there serves the first request
	first <- conn
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		select {
		case c := <-first:
			return c, nil
		default:
			return x.s.connect(ctx)
		}
	}
	h1 := &http.Transport{DialContext: dial, DialTLSContext: dial, DisableCompression: true, MaxIdleConnsPerHost: 8, IdleConnTimeout: 90 * time.Second}
	return &xclient{rt: h1, alive: func() bool { return true }, stop: func() {
		h1.CloseIdleConnections()
		select {
		case c := <-first:
			_ = c.Close()
		default:
		}
	}}, nil
}

// connectQUIC is for HTTP/3. As in Xray, the handshake is that of Chrome whatever the fingerprint, and BBR rules the speed.
func (x *xhttp) connectQUIC(ctx context.Context) (*xclient, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	pc, err := x.s.via.ListenUDP(ctx, x.s.server)
	if err != nil {
		return nil, err
	}
	keep := 10 * time.Second
	if p := x.o.Xmux.HKeepAlivePeriod; p != 0 {
		keep = max(0, time.Duration(p)*time.Second)
	}
	c, err := quicx.Open(ctx, pc, x.s.server, x.s.cfg.TLS, quicx.Options{StreamWindow: 8 << 20, ConnWindow: 20 << 20, IdleTimeout: 5 * time.Minute,
		KeepAlive: keep, UniStreams: 16, Chrome: true})
	if err != nil {
		return nil, err
	}
	_ = c.UseBBR("") // the standard profile: no error
	return &xclient{rt: (&http3.Transport{DisableCompression: true}).NewClientConn(c.Conn), alive: c.Alive, stop: func() { _ = c.Close() }}, nil
}

// ---------- requests ----------

func (x *xhttp) sessionID() string {
	if n := x.o.SessionIDLength.pick(); x.o.SessionIDTable != "" && n > 0 {
		return randomString(n, x.o.SessionIDTable)
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func randomString(n int, table string) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = table[mrand.IntN(len(table))]
	}
	return string(b)
}

// tokenish padding looks like a token and takes size bytes after the Huffman coding of HTTP/2 headers.
func tokenish(size int) string {
	s := randomString(max(1, int(math.Ceil(float64(size)/0.8))), base62)
	for i := 0; i < 150; i++ {
		switch d := int(hpack.HuffmanEncodeLength(s)) - size; {
		case d < -2:
			s += string("XZ"[i&1])
		case d > 2 && len(s) > 1:
			s = s[:len(s)-1]
		default:
			return s
		}
	}
	return s
}

func place(r *http.Request, where, key, value string) {
	switch where {
	case inPath:
		if !strings.HasSuffix(r.URL.Path, "/") {
			r.URL.Path += "/"
		}
		r.URL.Path += value
	case inQuery:
		q := r.URL.Query()
		q.Set(key, value)
		r.URL.RawQuery = q.Encode()
	case inHeader:
		r.Header.Set(key, value)
	case inCookie:
		r.AddCookie(&http.Cookie{Name: key, Value: value})
	}
}

// fill sets the headers, the padding, the session and, for a packet, its number.
func (x *xhttp) fill(r *http.Request, session, seq string) {
	browser.Headers(r.Header, browser.Fetch)
	x.s.headers(r.Header)
	size := x.o.XPaddingBytes.or(100, 1000).pick()
	where, key, header, padding := inHeaderQuery, "x_padding", "Referer", ""
	if x.o.XPaddingObfsMode {
		where, key, header = x.o.XPaddingPlacement, x.o.XPaddingKey, x.o.XPaddingHeader
		if x.o.XPaddingMethod == "tokenish" {
			padding = tokenish(size)
		}
	}
	if padding == "" {
		padding = strings.Repeat("X", size) // X takes 8 bits in HPACK: compression does not change the length
	}
	switch where {
	case inHeaderQuery:
		u := *r.URL
		u.RawQuery = key + "=" + padding
		r.Header.Set(header, u.String())
	case inHeader:
		r.Header.Set(header, padding)
	default:
		place(r, where, key, padding)
	}
	if session != "" {
		place(r, x.o.SessionIDPlacement, x.o.SessionIDKey, session)
	}
	if seq != "" {
		place(r, x.o.SeqPlacement, x.o.SeqKey, seq)
	}
}

// post sends one packet of the uplink.
func (x *xhttp) post(ctx context.Context, session string, seq int64, data []byte) error {
	c, err := x.client(ctx, 1)
	if err != nil {
		return err
	}
	defer x.release(c)
	r, err := http.NewRequestWithContext(ctx, x.o.UplinkHTTPMethod, x.base.String(), nil)
	if err != nil {
		return err
	}
	x.fill(r, session, strconv.FormatInt(seq, 10))
	switch p := x.o.UplinkDataPlacement; p {
	case inHeader, inCookie:
		size := x.o.UplinkChunkSize.or(3000, 4000)
		if p == inCookie {
			size = x.o.UplinkChunkSize.or(2048, 3072)
		}
		text := base64.RawURLEncoding.EncodeToString(data)
		for i := 0; text != ""; i++ {
			n := min(max(64, size.pick()), len(text))
			if p == inHeader {
				r.Header.Set(fmt.Sprintf("%s-%d", x.o.UplinkDataKey, i), text[:n])
			} else {
				r.AddCookie(&http.Cookie{Name: fmt.Sprintf("%s_%d", x.o.UplinkDataKey, i), Value: text[:n]})
			}
			text = text[n:]
		}
	default:
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(data)), int64(len(data))
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
	}
	resp, err := c.rt.RoundTrip(r)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("xhttp: the server answered %s", resp.Status)
	}
	return nil
}

func (x *xhttp) dial(ctx context.Context) (net.Conn, error) {
	mode := x.o.Mode
	if mode == "auto" {
		switch {
		case x.s.cfg.TLS == nil || x.s.cfg.TLS.Reality == nil:
			mode = "packet-up"
		case x.down != x:
			mode = "stream-up"
		default:
			mode = "stream-one"
		}
	}
	grpcLike := func(r *http.Request) {
		if !x.o.NoGRPCHeader { // proxies do not buffer the body of a gRPC request
			r.Header.Set("Content-Type", "application/grpc")
		}
	}
	if mode == "stream-one" {
		c, err := x.client(ctx, 1)
		if err != nil {
			return nil, err
		}
		d, err := open(c.rt, x.o.UplinkHTTPMethod, x.base.String(), true, func(r *http.Request) { x.fill(r, "", ""); grpcLike(r) })
		if err != nil {
			x.release(c)
			return nil, err
		}
		return &xconn{duplex: d, w: d, done: func() { x.release(c) }}, nil
	}

	session := x.sessionID()
	dc, err := x.down.client(ctx, 1)
	if err != nil {
		return nil, err
	}
	d, err := open(dc.rt, http.MethodGet, x.down.base.String(), false, func(r *http.Request) { x.down.fill(r, session, "") })
	if err != nil {
		x.down.release(dc)
		return nil, err
	}
	if mode == "stream-up" {
		uc, err := x.client(ctx, 1)
		if err == nil {
			var u *duplex
			if u, err = open(uc.rt, x.o.UplinkHTTPMethod, x.base.String(), true, func(r *http.Request) { x.fill(r, session, ""); grpcLike(r) }); err == nil {
				go func() { _, _ = io.Copy(io.Discard, u) }() // the answer to an upload carries only padding
				return &xconn{duplex: d, w: u, done: func() { x.release(uc); x.down.release(dc) }}, nil
			}
			x.release(uc)
		}
		_ = d.Close()
		x.down.release(dc)
		return nil, err
	}
	u := newUploader(x, session)
	return &xconn{duplex: d, w: u, done: func() { x.down.release(dc) }}, nil
}

// xconn joins the two directions.
type xconn struct {
	*duplex
	w    io.WriteCloser
	once sync.Once
	done func()
}

func (c *xconn) Write(p []byte) (int, error) { return c.w.Write(p) }

func (c *xconn) Close() error {
	err := errors.Join(c.w.Close(), c.duplex.Close())
	c.once.Do(c.done)
	return err
}

// uploader collects small writes into packets: a request per write would be very slow.
type uploader struct {
	x       *xhttp
	session string
	max     int
	ctx     context.Context
	cancel  context.CancelFunc

	mu     sync.Mutex
	change *sync.Cond
	data   []byte
	closed bool
	err    error
}

// maxPosts is how many packets may be on the way at once. Servers keep up to 30 that came out of order.
const maxPosts = 8

func newUploader(x *xhttp, session string) *uploader {
	u := &uploader{x: x, session: session, max: x.o.ScMaxEachPostBytes.or(1000000, 1000000).pick()}
	u.ctx, u.cancel = context.WithCancel(context.Background())
	u.change = sync.NewCond(&u.mu)
	go u.run()
	return u
}

func (u *uploader) Write(p []byte) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	sent := 0
	for sent < len(p) {
		for len(u.data) >= u.max && !u.closed && u.err == nil {
			u.change.Wait()
		}
		if u.err != nil {
			return sent, u.err
		}
		if u.closed {
			return sent, io.ErrClosedPipe
		}
		n := min(len(p)-sent, u.max-len(u.data))
		u.data = append(u.data, p[sent:sent+n]...)
		sent += n
		u.change.Broadcast()
	}
	return sent, nil
}

// Close lets what has been written go out.
func (u *uploader) Close() error {
	u.mu.Lock()
	u.closed = true
	u.change.Broadcast()
	u.mu.Unlock()
	return nil
}

func (u *uploader) fail(err error) {
	u.mu.Lock()
	if u.err == nil {
		u.err = err
	}
	u.change.Broadcast()
	u.mu.Unlock()
	u.cancel()
}

func (u *uploader) run() {
	defer u.cancel()
	var last time.Time
	var wg sync.WaitGroup
	defer wg.Wait() // before cancel: the last packets are still on the way
	slots := make(chan struct{}, maxPosts)
	for seq := int64(0); ; seq++ {
		u.mu.Lock()
		for len(u.data) == 0 && !u.closed && u.err == nil {
			u.change.Wait()
		}
		stop := u.err != nil || len(u.data) == 0
		u.mu.Unlock()
		if stop {
			return
		}
		pause := time.Duration(u.x.o.ScMinPostsIntervalMs.or(30, 30).pick())*time.Millisecond - time.Since(last)
		if seq > 0 && pause > 0 {
			time.Sleep(pause) // meanwhile the packet grows
		}
		slots <- struct{}{}
		u.mu.Lock()
		data := u.data
		u.data = nil
		u.change.Broadcast()
		u.mu.Unlock()
		last = time.Now()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			if err := u.x.post(u.ctx, u.session, seq, data); err != nil {
				u.fail(err)
			}
		}()
	}
}
