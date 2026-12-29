package stream

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/browser"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

// duplex is one HTTP request used as a connection: its body goes up, the body of the response comes down.
type duplex struct {
	up     *io.PipeWriter // nil: nothing is sent
	cancel context.CancelFunc
	ready  chan struct{} // closed when body or err is set
	body   io.ReadCloser
	header http.Header // of the response
	err    error
	dl     wire.Limit
	addr   net.Conn // for LocalAddr and RemoteAddr; may be nil
}

// open sends the request and returns at once: a server may answer only after it has got some data.
func open(rt http.RoundTripper, method, link string, upload bool, fill func(*http.Request)) (*duplex, error) {
	ctx, cancel := context.WithCancel(context.Background())
	d := &duplex{cancel: cancel, ready: make(chan struct{})}
	var body io.Reader
	var pr *io.PipeReader
	if upload {
		pr, d.up = io.Pipe()
		body = pr
	}
	req, err := http.NewRequestWithContext(ctx, method, link, body)
	if err != nil {
		cancel()
		return nil, err
	}
	fill(req)
	go func() {
		resp, err := rt.RoundTrip(req)
		if err == nil && resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			err = fmt.Errorf("the server answered %s", resp.Status)
		}
		if err != nil {
			d.err = err
			if pr != nil {
				_ = pr.CloseWithError(err)
			}
			cancel()
		} else {
			d.body, d.header = resp.Body, resp.Header
		}
		close(d.ready)
	}()
	return d, nil
}

func (d *duplex) Read(p []byte) (int, error) {
	<-d.ready
	if d.err != nil {
		return 0, d.dl.Wrap(d.err)
	}
	n, err := d.body.Read(p)
	return n, d.dl.Wrap(err)
}

func (d *duplex) Write(p []byte) (int, error) {
	if d.up == nil {
		return 0, io.ErrClosedPipe
	}
	return d.up.Write(p)
}

func (d *duplex) Close() error {
	d.dl.Set(time.Time{}, nil)
	if d.up != nil {
		_ = d.up.Close()
	}
	d.cancel() // also ends a read that is waiting
	select {
	case <-d.ready:
		if d.body != nil {
			return d.body.Close()
		}
	default:
	}
	return nil
}

// interrupt ends a read that is waiting. To cancel the request is not enough after the answer: while its body waits for data
// to send, the HTTP library does not look at the context.
func (d *duplex) interrupt() {
	d.cancel()
	<-d.ready
	if d.body != nil {
		_ = d.body.Close()
	}
}

func (d *duplex) SetReadDeadline(t time.Time) error { d.dl.Set(t, d.interrupt); return nil }

// The body is handed over to the HTTP library, which has no write deadline.
func (d *duplex) SetWriteDeadline(time.Time) error { return nil }
func (d *duplex) SetDeadline(t time.Time) error    { return d.SetReadDeadline(t) }

func (d *duplex) LocalAddr() net.Addr {
	if d.addr != nil {
		return d.addr.LocalAddr()
	}
	return &net.TCPAddr{}
}

func (d *duplex) RemoteAddr() net.Addr {
	if d.addr != nil {
		return d.addr.RemoteAddr()
	}
	return &net.TCPAddr{}
}

func newH2Transport(keepAlive time.Duration) *http2.Transport {
	t := &http2.Transport{}
	if uni.HTTPStreamWindow > 0 { // the error would be about a transport that is configured already
		t, _ = http2.ConfigureTransports(&http.Transport{HTTP2: &http.HTTP2Config{MaxReceiveBufferPerStream: uni.HTTPStreamWindow, MaxReceiveBufferPerConnection: uni.HTTPConnWindow}})
	}
	t.AllowHTTP, t.DisableCompression, t.ReadIdleTimeout, t.PingTimeout = true, true, keepAlive, 15*time.Second
	t.MaxDecoderHeaderTableSize, t.MaxHeaderListSize = 65536, 262144
	return t
}

// chromeKeepAlive is how often Chrome pings an idle HTTP/2 connection.
const chromeKeepAlive = 45 * time.Second

// h2pool shares HTTP/2 connections between streams.
type h2pool struct {
	s      *Stream
	t      *http2.Transport
	mu     sync.Mutex // also held while dialing: the others wait and share the new connection
	conns  []*http2.ClientConn
	closed bool
	prior  bool // a server that chooses nothing in ALPN speaks HTTP/2 all the same
}

func newPool(s *Stream) *h2pool { return &h2pool{s: s, t: newH2Transport(chromeKeepAlive)} }

func (p *h2pool) get(ctx context.Context) (*http2.ClientConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, net.ErrClosed
	}
	alive := p.conns[:0]
	var free *http2.ClientConn
	for _, c := range p.conns {
		if st := c.State(); st.Closed || st.Closing && st.StreamsActive == 0 {
			continue
		}
		alive = append(alive, c)
		if free == nil && c.CanTakeNewRequest() {
			free = c
		}
	}
	clear(p.conns[len(alive):])
	p.conns = alive
	if free != nil {
		return free, nil
	}
	c, err := p.s.connect(ctx)
	if err != nil {
		return nil, err
	}
	if t, ok := c.(tlsx.Conn); ok && t.Protocol() != "h2" && !(p.prior && t.Protocol() == "") && p.s.cfg.TLS.Reality == nil {
		_ = c.Close()
		return nil, errors.New("the server does not speak HTTP/2")
	}
	cc, err := newH2Conn(p.t, c)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	p.conns = append(p.conns, cc)
	return cc, nil
}

func (p *h2pool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

// ---------- gRPC ----------

type grpc struct {
	*h2pool
	path string
}

func newGRPC(s *Stream) *grpc { return &grpc{newPool(s), grpcPath(s.cfg.ServiceName, s.cfg.MultiMode)} }

// grpcPath: "name" is /name/Tun, "/my/path/A|B" is a path of its own with the names of both methods, as in Xray.
func grpcPath(name string, multi bool) string {
	if !strings.HasPrefix(name, "/") {
		if multi {
			return "/" + url.PathEscape(name) + "/TunMulti"
		}
		return "/" + url.PathEscape(name) + "/Tun"
	}
	parts := strings.Split(name[1:], "/")
	last := len(parts) - 1
	methods := strings.Split(parts[last], "|")
	parts[last] = methods[0]
	if multi && len(methods) > 1 {
		parts[last] = methods[1]
	}
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return "/" + strings.Join(parts, "/")
}

func (g *grpc) dial(ctx context.Context) (net.Conn, error) {
	cc, err := g.get(ctx)
	if err != nil {
		return nil, err
	}
	d, err := open(cc, http.MethodPost, g.s.scheme()+"://"+g.s.host()+g.path, true, func(r *http.Request) {
		r.Header.Set("Content-Type", "application/grpc")
		r.Header.Set("TE", "trailers")
		r.Header.Set("User-Agent", browser.UserAgent())
		g.s.headers(r.Header)
	})
	if err != nil {
		return nil, err
	}
	return &grpcConn{duplex: d, r: bufio.NewReaderSize(d, 16<<10)}, nil
}

// grpcConn: every write is a message Hunk{bytes data = 1}. MultiHunk differs only in that data may repeat, so one
// reader understands both.
type grpcConn struct {
	*duplex
	r       *bufio.Reader
	message int // left in the message, with the headers of its fields
	data    int // left in the field
	mu      sync.Mutex
}

func (c *grpcConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for sent := 0; ; {
		part := p[sent:min(len(p), sent+32<<10)]
		b := make([]byte, 5, len(part)+16)
		b = append(binary.AppendUvarint(append(b, 0x0a), uint64(len(part))), part...)
		binary.BigEndian.PutUint32(b[1:], uint32(len(b)-5))
		if _, err := c.duplex.Write(b); err != nil {
			return sent, err
		}
		if sent += len(part); sent == len(p) {
			return sent, nil
		}
	}
}

func (c *grpcConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for c.data == 0 {
		if c.message == 0 {
			var h [5]byte
			if _, err := io.ReadFull(c.r, h[:]); err != nil {
				return 0, err
			}
			if h[0] != 0 {
				return 0, errors.New("grpc: compressed message")
			}
			size := binary.BigEndian.Uint32(h[1:])
			if size > 1<<30 {
				return 0, errors.New("grpc: message is too big")
			}
			c.message = int(size)
			continue
		}
		tag, err := c.r.ReadByte()
		if err != nil {
			return 0, err
		}
		if tag != 0x0a {
			return 0, fmt.Errorf("grpc: unexpected field %#x", tag)
		}
		size, err := binary.ReadUvarint(c.r)
		if err != nil {
			return 0, err
		}
		used := 1 + len(binary.AppendUvarint(nil, size))
		if size > uint64(c.message-used) || used > c.message {
			return 0, errors.New("grpc: bad message")
		}
		c.data = int(size)
		c.message -= used + c.data
	}
	n, err := c.r.Read(p[:min(len(p), c.data)])
	c.data -= n
	return n, err
}

// ---------- HTTP/2 as V2Ray has it: the bodies of one PUT request ----------

type plainH2 struct{ *h2pool }

func newHTTP2(s *Stream) *plainH2 { return &plainH2{newPool(s)} }

func (h *plainH2) dial(ctx context.Context) (net.Conn, error) {
	cc, err := h.get(ctx)
	if err != nil {
		return nil, err
	}
	return open(cc, http.MethodPut, h.s.scheme()+"://"+h.s.host()+cleanPath(h.s.cfg.Path), true, func(r *http.Request) {
		r.Header.Set("User-Agent", browser.UserAgent())
		r.Header.Set("Accept-Encoding", "identity")
		h.s.headers(r.Header)
	})
}
