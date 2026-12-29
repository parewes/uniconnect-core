package stream

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/apernet/quic-go/http3"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/quicx"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
)

// Tunnels opens connections with the method CONNECT of HTTP/2 or HTTP/3. All of them share one connection to the server.
type Tunnels struct {
	pool *h2pool // HTTP/2
	s    *Stream

	quic   quicx.Shared[*h3session]
	server uni.Target
	via    uni.Dialer
	tls    tlsx.Config
	bbr    string
}

// NewTunnels: h3 is HTTP/3; bbr is the profile of its congestion control.
func NewTunnels(via uni.Dialer, server uni.Target, t tlsx.Config, h3 bool, bbr string) (*Tunnels, error) {
	x := &Tunnels{server: server, via: via, tls: t, bbr: bbr}
	if !h3 {
		t.ALPN = []string{"h2"}
		s, err := New(Config{TLS: &t}, via, server)
		if err != nil {
			return nil, err
		}
		if t.Fingerprint != "" { // a browser offers http/1.1 too
			s.cfg.TLS.ALPN = []string{"h2", "http/1.1"}
		}
		x.pool = newPool(s)
		x.pool.prior = true
		return x, nil
	}
	if t.Reality != nil {
		return nil, errors.New("REALITY does not work over QUIC")
	}
	if err := t.Check(); err != nil {
		return nil, err
	}
	if x.tls.ServerName == "" {
		x.tls.ServerName = server.Name()
	}
	if len(x.tls.ALPN) == 0 {
		x.tls.ALPN = []string{http3.NextProtoH3}
	}
	x.quic.Open = x.openQUIC
	return x, nil
}

// Connect returns when the server has answered, with the headers of the answer.
func (x *Tunnels) Connect(ctx context.Context, authority string, h http.Header) (net.Conn, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	if x.pool == nil {
		return x.connectQUIC(ctx, authority, h)
	}
	cc, err := x.pool.get(ctx)
	if err != nil {
		return nil, nil, err
	}
	d, err := open(cc, http.MethodConnect, "https://"+authority, true, func(r *http.Request) {
		for k, v := range h {
			r.Header[k] = v
		}
	})
	if err != nil {
		return nil, nil, err
	}
	select {
	case <-d.ready:
	case <-ctx.Done():
		_ = d.Close()
		return nil, nil, context.Cause(ctx)
	}
	if d.err != nil {
		return nil, nil, d.err
	}
	return tunnel{d}, d.header, nil
}

// tunnel is a request that can end its body while the answer goes on.
type tunnel struct{ *duplex }

func (t tunnel) CloseWrite() error { return t.up.Close() }

type h3session struct {
	*quicx.Conn
	h3 *http3.ClientConn
}

func (x *Tunnels) openQUIC(ctx context.Context) (*h3session, error) {
	pc, err := x.via.ListenUDP(ctx, x.server)
	if err != nil {
		return nil, err
	}
	c, err := quicx.Open(ctx, pc, x.server, &x.tls, quicx.Options{StreamWindow: uni.StreamWindow, ConnWindow: uni.ConnWindow,
		IdleTimeout: 70 * time.Second, KeepAlive: 15 * time.Second, UniStreams: 16, Chrome: x.tls.Fingerprint != ""})
	if err != nil {
		return nil, err
	}
	if err := c.UseBBR(x.bbr); err != nil {
		_ = c.Close()
		return nil, err
	}
	return &h3session{c, (&http3.Transport{}).NewClientConn(c.Conn)}, nil
}

func (x *Tunnels) connectQUIC(ctx context.Context, authority string, h http.Header) (net.Conn, http.Header, error) {
	s, err := x.quic.Get(ctx)
	if err != nil {
		return nil, nil, err
	}
	r, err := s.h3.OpenRequestStream(ctx)
	if err != nil {
		return nil, nil, quicx.Error(err)
	}
	stop := context.AfterFunc(ctx, func() { _ = r.SetDeadline(time.Unix(1, 0)) })
	req := (&http.Request{Method: http.MethodConnect, URL: &url.URL{Scheme: "https", Host: authority}, Host: authority, Header: h}).WithContext(ctx)
	c := &h3Conn{RequestStream: r, c: s.Conn}
	var resp *http.Response
	if err = r.SendRequestHeader(req); err == nil {
		resp, err = r.ReadResponse()
	}
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("the server answered %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	if !stop() {
		err = context.Cause(ctx)
	}
	if err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	return c, resp.Header, nil
}

func (x *Tunnels) Reset() {
	if x.pool == nil {
		x.quic.Reset()
		return
	}
	x.pool.mu.Lock()
	defer x.pool.mu.Unlock()
	for _, c := range x.pool.conns {
		_ = c.Close()
	}
	x.pool.conns = nil
}

func (x *Tunnels) Close() error {
	if x.pool == nil {
		return x.quic.Close()
	}
	x.pool.close()
	return nil
}

type h3Conn struct {
	*http3.RequestStream
	c *quicx.Conn
}

func (c *h3Conn) Read(p []byte) (int, error) {
	n, err := c.RequestStream.Read(p)
	return n, quicx.Error(err)
}

func (c *h3Conn) Write(p []byte) (int, error) {
	n, err := c.RequestStream.Write(p)
	return n, quicx.Error(err)
}

func (c *h3Conn) CloseWrite() error    { return c.RequestStream.Close() }
func (c *h3Conn) LocalAddr() net.Addr  { return c.c.LocalAddr() }
func (c *h3Conn) RemoteAddr() net.Addr { return c.c.RemoteAddr() }

func (c *h3Conn) Close() error {
	c.CancelRead(0x10c) // H3_REQUEST_CANCELLED
	err := c.RequestStream.Close()
	_ = c.SetWriteDeadline(time.Now())
	return err
}
