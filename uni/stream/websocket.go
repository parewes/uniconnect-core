package stream

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni/browser"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

// upgrade sends an HTTP/1.1 upgrade request and returns the connection after "101 Switching Protocols".
func (s *Stream) upgrade(ctx context.Context, path string, set func(http.Header)) (net.Conn, *bufio.Reader, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	c, err := s.connect(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	fail := func(err error) (net.Conn, *bufio.Reader, http.Header, error) {
		_ = c.Close()
		return nil, nil, nil, err
	}
	u, err := url.ParseRequestURI(path)
	if err != nil {
		return fail(err)
	}
	req := &http.Request{Method: http.MethodGet, URL: u, Host: s.host(), Header: http.Header{}, ProtoMajor: 1, ProtoMinor: 1}
	browser.Headers(req.Header, browser.WebSocket)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	s.headers(req.Header)
	if h := req.Header.Get("Host"); h != "" {
		req.Host = h
		req.Header.Del("Host")
	}
	set(req.Header)
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	r := bufio.NewReader(c)
	err = req.Write(c)
	var resp *http.Response
	if err == nil {
		resp, err = http.ReadResponse(r, req)
	}
	if !stop() {
		return fail(context.Cause(ctx))
	}
	if err != nil {
		return fail(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		return fail(fmt.Errorf("the server refused to upgrade: %s", resp.Status))
	}
	return c, r, resp.Header, nil
}

func cleanPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

// ---------- HTTPUpgrade: after the handshake the connection is an ordinary stream ----------

func (s *Stream) httpUpgrade(ctx context.Context) (net.Conn, error) {
	path, _ := earlyData(cleanPath(s.cfg.Path))
	c, r, _, err := s.upgrade(ctx, path, func(http.Header) {})
	if err != nil {
		return nil, err
	}
	return wire.Buffered(c, r), nil
}

// ---------- WebSocket ----------

// earlyData takes "ed=2048" out of the path: Xray keeps this option there.
func earlyData(path string) (string, int) {
	u, err := url.Parse(path)
	if err != nil {
		return path, 0
	}
	q := u.Query()
	if !q.Has("ed") {
		return path, 0
	}
	n, _ := strconv.Atoi(q.Get("ed"))
	q.Del("ed")
	u.RawQuery = q.Encode()
	return u.String(), n
}

func (s *Stream) websocket(ctx context.Context) (net.Conn, error) {
	path, early := earlyData(cleanPath(s.cfg.Path))
	if s.cfg.EarlyData > 0 {
		early = s.cfg.EarlyData
	}
	if early > 0 {
		return &earlyWS{open: func(first []byte) (net.Conn, error) { return s.wsDial(context.WithoutCancel(ctx), path, first) },
			max: early, ready: make(chan struct{})}, nil
	}
	return s.wsDial(ctx, path, nil)
}

func (s *Stream) wsDial(ctx context.Context, path string, early []byte) (net.Conn, error) {
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	key := base64.StdEncoding.EncodeToString(nonce[:])
	c, r, h, err := s.upgrade(ctx, path, func(h http.Header) {
		h["Sec-WebSocket-Key"] = []string{key}
		h["Sec-WebSocket-Version"] = []string{"13"}
		if len(early) > 0 {
			name := s.cfg.EarlyDataHeader
			if name == "" {
				name = "Sec-WebSocket-Protocol"
			}
			h[name] = []string{base64.RawURLEncoding.EncodeToString(early)}
		}
	})
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if h.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		_ = c.Close()
		return nil, errors.New("websocket: bad answer of the server")
	}
	return &wsConn{Conn: c, r: r}, nil
}

const (
	opContinue = 0
	opText     = 1
	opBinary   = 2
	opClose    = 8
	opPing     = 9
	opPong     = 10
	maxControl = 125
)

// wsConn is a stream over binary messages (RFC 6455).
type wsConn struct {
	net.Conn
	r    *bufio.Reader
	left uint64 // of the current data frame
	mu   sync.Mutex
}

func (c *wsConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for c.left == 0 {
		var h [8]byte
		if _, err := io.ReadFull(c.r, h[:2]); err != nil {
			return 0, err
		}
		op, size := h[0]&15, uint64(h[1]&127)
		if h[1]&128 != 0 || h[0]&0x70 != 0 {
			return 0, errors.New("websocket: bad frame")
		}
		switch size {
		case 126:
			if _, err := io.ReadFull(c.r, h[:2]); err != nil {
				return 0, err
			}
			size = uint64(binary.BigEndian.Uint16(h[:]))
		case 127:
			if _, err := io.ReadFull(c.r, h[:8]); err != nil {
				return 0, err
			}
			size = binary.BigEndian.Uint64(h[:])
		}
		switch op {
		case opContinue, opText, opBinary:
			c.left = size
		case opClose:
			return 0, io.EOF
		case opPing, opPong:
			if size > maxControl {
				return 0, errors.New("websocket: bad control frame")
			}
			body := make([]byte, size)
			if _, err := io.ReadFull(c.r, body); err != nil {
				return 0, err
			}
			if op == opPing {
				if err := c.frame(opPong, body); err != nil {
					return 0, err
				}
			}
		default:
			return 0, fmt.Errorf("websocket: unknown frame %d", op)
		}
	}
	if uint64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= uint64(n)
	return n, err
}

func (c *wsConn) frame(op byte, p []byte) error {
	b := append(make([]byte, 0, len(p)+14), 128|op)
	switch n := len(p); {
	case n <= maxControl:
		b = append(b, 128|byte(n))
	case n <= 0xffff:
		b = binary.BigEndian.AppendUint16(append(b, 128|126), uint16(n))
	default:
		b = binary.BigEndian.AppendUint64(append(b, 128|127), uint64(n))
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	b = append(b, mask[:]...)
	at := len(b)
	b = append(b, p...)
	for i := range p {
		b[at+i] ^= mask[i&3]
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.Conn.Write(b)
	return err
}

func (c *wsConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.frame(opBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsConn) Close() error {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(time.Second))
	_ = c.frame(opClose, []byte{3, 232}) // 1000: normal closure
	return c.Conn.Close()
}

// earlyWS dials when the first data is there, because the data goes into the handshake itself: one round trip less.
type earlyWS struct {
	open  func(first []byte) (net.Conn, error)
	max   int
	ready chan struct{} // closed when conn or err is set

	mu      sync.Mutex
	started bool
	closed  bool
	conn    net.Conn
	err     error
	rd, wd  time.Time
}

func (c *earlyWS) begin() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started {
		return false
	}
	c.started = true
	return true
}

func (c *earlyWS) Write(p []byte) (int, error) {
	n := 0
	if c.begin() {
		n = min(len(p), c.max)
		conn, err := c.open(p[:n])
		c.mu.Lock()
		if err == nil && c.closed {
			_ = conn.Close()
			err = net.ErrClosed
		}
		if err == nil {
			_ = conn.SetReadDeadline(c.rd)
			_ = conn.SetWriteDeadline(c.wd)
			c.conn = conn
		}
		c.err = err
		close(c.ready)
		c.mu.Unlock()
	}
	<-c.ready
	if c.err != nil {
		return 0, c.err
	}
	if n == len(p) {
		return n, nil
	}
	m, err := c.conn.Write(p[n:])
	return n + m, err
}

func (c *earlyWS) Read(p []byte) (int, error) {
	<-c.ready
	if c.err != nil {
		return 0, c.err
	}
	return c.conn.Read(p)
}

func (c *earlyWS) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if !c.started {
		c.started, c.err = true, net.ErrClosed
		close(c.ready)
	}
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

func (c *earlyWS) LocalAddr() net.Addr  { return &net.TCPAddr{} }
func (c *earlyWS) RemoteAddr() net.Addr { return &net.TCPAddr{} }
func (c *earlyWS) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}
func (c *earlyWS) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rd = t; c.conn != nil {
		return c.conn.SetReadDeadline(t)
	}
	return nil
}
func (c *earlyWS) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.wd = t; c.conn != nil {
		return c.conn.SetWriteDeadline(t)
	}
	return nil
}
