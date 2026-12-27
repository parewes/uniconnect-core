// Package naive is a client for the servers of NaiveProxy (https://github.com/klzgrad/naiveproxy): CONNECT of HTTP/2 or
// HTTP/3 with a padding of the first packets. The TLS is that of Chrome, HTTP/2 is the one of Go: NaiveProxy itself, which
// has the network code of Chrome inside, is a better disguise.
package naive

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/mux"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

type Config struct {
	Server   uni.Target
	Username string
	Password string
	TLS      tlsx.Config
	QUIC     bool
	Headers  map[string]string
	UoT      bool // UDP over TCP, as sing-box has it: other servers carry no UDP
}

type client struct {
	c Config
	t *stream.Tunnels
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	if c.TLS.Fingerprint == "" && !c.QUIC {
		c.TLS.Fingerprint = "chrome"
	}
	t, err := stream.NewTunnels(via, c.Server, c.TLS, c.QUIC, "")
	if err != nil {
		return nil, fmt.Errorf("naive: %w", err)
	}
	return &client{c, t}, nil
}

// paddingHeader hides the size of the headers. The first characters do not get shorter in HPACK.
func paddingHeader() string {
	b := make([]byte, 30+rand.IntN(32))
	for i := range b {
		if b[i] = '~'; i < 16 {
			b[i] = "!#$()+<>?@[]^`{}"[rand.IntN(16)]
		}
	}
	return string(b)
}

func (n *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	h := http.Header{}
	for k, v := range n.c.Headers {
		h.Set(k, v)
	}
	h.Set("Padding", paddingHeader())
	h.Set("Padding-Type-Request", "1, 0")
	if n.c.Username != "" || n.c.Password != "" {
		h.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(n.c.Username+":"+n.c.Password)))
	}
	c, answer, err := n.t.Connect(ctx, to.String(), h)
	if err != nil {
		return nil, fmt.Errorf("naive: %w", err)
	}
	if answer.Get("Padding") == "" && answer.Get("Padding-Type-Reply") != "1" { // an ordinary proxy
		return c, nil
	}
	return &conn{Conn: c}, nil
}

func (n *client) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	if !n.c.UoT {
		return nil, uni.ErrNoUDP
	}
	c, err := n.DialTCP(ctx, mux.UoTTarget)
	if err != nil {
		return nil, err
	}
	pc, err := mux.NewUoT(c, first)
	if err != nil {
		_ = c.Close()
	}
	return pc, err
}

func (n *client) Reset()       { n.t.Reset() }
func (n *client) Close() error { return n.t.Close() }

const padded = 8 // so many reads and writes at the beginning

type conn struct {
	net.Conn
	mu   sync.Mutex
	sent int

	got, left, skip int
}

func (c *conn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	all := len(p)
	for len(p) > 0 && c.sent < padded {
		n := min(len(p), 0xffff)
		padding := rand.IntN(256)
		b := append(binary.BigEndian.AppendUint16(make([]byte, 0, 3+n+padding), uint16(n)), byte(padding))
		b = append(append(b, p[:n]...), make([]byte, padding)...)
		if _, err := c.Conn.Write(b); err != nil {
			return all - len(p), err
		}
		c.sent++
		p = p[n:]
	}
	if len(p) > 0 {
		if n, err := c.Conn.Write(p); err != nil {
			return all - len(p) + n, err
		}
	}
	return all, nil
}

func (c *conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for c.left == 0 {
		if c.skip > 0 {
			if _, err := io.CopyN(io.Discard, c.Conn, int64(c.skip)); err != nil {
				return 0, err
			}
			c.skip = 0
		}
		if c.got == padded {
			return c.Conn.Read(p)
		}
		var h [3]byte
		if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
			return 0, err
		}
		c.got++
		c.left, c.skip = int(binary.BigEndian.Uint16(h[:])), int(h[2])
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

func (c *conn) CloseWrite() error { return wire.CloseWrite(c.Conn) }
