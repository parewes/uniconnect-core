package stream

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"sync"
	"time"

	restls "github.com/metacubex/restls-client-go"
	"github.com/xtaci/smux"

	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

// ---------- simple-obfs: http ----------

// obfsHTTP begins like an upgrade to WebSocket; after that the data goes as it is.
type obfsHTTP struct {
	net.Conn
	host string

	mu    sync.Mutex
	begun bool

	answered bool
	left     []byte
}

func (c *obfsHTTP) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.begun {
		return c.Conn.Write(p)
	}
	c.begun = true
	var key [16]byte
	_, _ = rand.Read(key[:])
	b := fmt.Appendf(nil, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/7.%d.%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nContent-Length: %d\r\n\r\n",
		c.host, mrand.IntN(54), mrand.IntN(2), base64.URLEncoding.EncodeToString(key[:]), len(p))
	if _, err := c.Conn.Write(append(b, p...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *obfsHTTP) Read(p []byte) (int, error) {
	for !c.answered {
		b := make([]byte, 4096)
		n, err := c.Conn.Read(b)
		c.left = append(c.left, b[:n]...)
		if i := bytes.Index(c.left, []byte("\r\n\r\n")); i >= 0 {
			c.answered, c.left = true, c.left[i+4:]
			break
		}
		if err != nil {
			return 0, err
		}
		if len(c.left) > 16<<10 {
			return 0, errors.New("obfs: the server has not answered as simple-obfs does")
		}
	}
	if len(c.left) > 0 {
		n := copy(p, c.left)
		c.left = c.left[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *obfsHTTP) CloseWrite() error { return wire.CloseWrite(c.Conn) }

// ---------- simple-obfs: tls ----------

// obfsTLS looks like TLS from outside: the first data is the session ticket of a ClientHello.
type obfsTLS struct {
	net.Conn
	host string

	mu    sync.Mutex
	begun bool

	answered bool
	left     int // of the record that is being read
}

const maxTLS = 16 << 10 // the data of one record

func (c *obfsTLS) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []byte
	for b := p; len(b) > 0; {
		n := min(len(b), maxTLS)
		if !c.begun {
			n = min(n, maxTLS-512) // the rest of the hello has to fit too
			c.begun = true
			out = falseHello(b[:n], c.host)
		} else {
			out = append(record(out, 23, n), b[:n]...)
		}
		b = b[n:]
	}
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

func record(out []byte, kind byte, size int) []byte {
	return binary.BigEndian.AppendUint16(append(out, kind, 3, 3), uint16(size))
}

func (c *obfsTLS) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for c.left == 0 {
		skip := 3
		if !c.answered { // ServerHello, ChangeCipherSpec and the beginning of a third record: their sizes never change
			c.answered, skip = true, 96+6+3
		}
		h := make([]byte, skip+2)
		if _, err := io.ReadFull(c.Conn, h); err != nil {
			return 0, err
		}
		c.left = int(binary.BigEndian.Uint16(h[skip:]))
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

func (c *obfsTLS) CloseWrite() error { return wire.CloseWrite(c.Conn) }

func falseHello(data []byte, host string) []byte {
	n := len(data) + len(host)
	b := binary.BigEndian.AppendUint16([]byte{22, 3, 1}, uint16(212+n))
	b = binary.BigEndian.AppendUint16(append(b, 1, 0), uint16(208+n))
	b = binary.BigEndian.AppendUint32(append(b, 3, 3), uint32(time.Now().Unix()))
	random := make([]byte, 28+32)
	_, _ = rand.Read(random)
	b = append(append(append(b, random[:28]...), 32), random[28:]...)
	b = append(b, 0x00, 0x38,
		0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0, 0x2f,
		0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a,
		0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d,
		0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
		0x01, 0x00)
	b = binary.BigEndian.AppendUint16(b, uint16(79+n))
	b = append(binary.BigEndian.AppendUint16(append(b, 0x00, 0x23), uint16(len(data))), data...)
	b = binary.BigEndian.AppendUint16(append(b, 0, 0), uint16(len(host)+5))
	b = binary.BigEndian.AppendUint16(b, uint16(len(host)+3))
	b = append(binary.BigEndian.AppendUint16(append(b, 0), uint16(len(host))), host...)
	return append(b,
		0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02,
		0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,
		0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05,
		0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01,
		0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
		0x00, 0x16, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00)
}

// ---------- gost-plugin ----------

type smuxConn struct {
	*smux.Stream
	session *smux.Session
}

func (c *smuxConn) Close() error { return errors.Join(c.Stream.Close(), c.session.Close()) }

func gostMux(c net.Conn, version int) (net.Conn, error) {
	cfg := smux.DefaultConfig()
	if version != 0 {
		cfg.Version = version
	}
	cfg.KeepAliveDisabled = true
	s, err := smux.Client(c, cfg)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	x, err := s.OpenStream()
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	return &smuxConn{x, s}, nil
}

// ---------- restls: the library of its authors, it is a TLS client of its own ----------

func (s *Stream) restls() (func(context.Context, net.Conn) (net.Conn, error), error) {
	t := s.cfg.TLS
	if t == nil || s.cfg.Password == "" {
		return nil, errors.New("restls: a site to borrow (sni) and a password are needed")
	}
	name := t.Fingerprint
	if name == "" {
		name = "chrome"
	}
	if len(t.PinnedSHA256) > 0 {
		return nil, errors.New("restls: the hash of a certificate is not supported")
	}
	cfg, err := restls.NewRestlsConfig(t.ServerName, s.cfg.Password, s.cfg.Hint, s.cfg.Script, name)
	if err != nil {
		return nil, fmt.Errorf("restls: %w", err)
	}
	cfg.InsecureSkipVerify, cfg.RootCAs = t.Insecure, t.RootCAs
	return func(ctx context.Context, c net.Conn) (net.Conn, error) {
		id := restls.HelloChrome_Auto
		if p := cfg.ClientID.Load(); p != nil {
			id = *p
		}
		u := restls.UClient(c, cfg.Clone(), id)
		return u, u.HandshakeContext(ctx)
	}, nil
}
