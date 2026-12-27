package ssr

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni/browser"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

func (s *client) pickObfs() (overhead int, err error) {
	switch name := strings.TrimSuffix(strings.ToLower(s.c.Obfs), "_compatible"); name {
	case "", "plain":
		s.disguise = func(c net.Conn) net.Conn { return c }
	case "http_simple", "http_post":
		s.disguise = func(c net.Conn) net.Conn { return &httpConn{Conn: c, s: s, post: name == "http_post"} }
	case "random_head":
		s.disguise = func(c net.Conn) net.Conn { return &headConn{knock{Conn: c, hello: randomHead}} }
	case "tls1.2_ticket_auth", "tls1.2_ticket_fastauth":
		t := &ticket{s: s}
		_, _ = rand.Read(t.id[:])
		s.disguise = t.conn
		return 5, nil
	default:
		return 0, fmt.Errorf("ssr: unknown obfs %q", s.c.Obfs)
	}
	return
}

func pickHost(list string) string {
	hosts := strings.Split(list, ",")
	return strings.TrimSpace(hosts[mrand.IntN(len(hosts))])
}

// ---------- http_simple, http_post: the first data goes as the address of a page ----------

type httpConn struct {
	net.Conn
	s    *client
	post bool

	mu    sync.Mutex
	begun bool

	answered bool
	left     []byte
}

func (c *httpConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.begun {
		return c.Conn.Write(p)
	}
	c.begun = true
	n := len(p)
	if most := c.s.m.iv + 30; n-most > 64 {
		n = most + mrand.IntN(65)
	}
	host, more := c.s.c.Server.Name(), ""
	if x := c.s.c.ObfsParam; x != "" {
		host, more, _ = strings.Cut(x, "#")
		more = strings.ReplaceAll(strings.ReplaceAll(more, "\\n", "\r\n"), "\n", "\r\n")
		more = strings.ReplaceAll(more, "\r\r", "\r")
	}
	if host = pickHost(host); c.s.c.Server.Port != 80 {
		host += ":" + strconv.Itoa(int(c.s.c.Server.Port))
	}
	b := &strings.Builder{}
	b.WriteString("GET /")
	if c.post {
		b.Reset()
		b.WriteString("POST /")
	}
	for _, x := range p[:n] {
		b.WriteString("%" + hex.EncodeToString([]byte{x}))
	}
	b.WriteString(" HTTP/1.1\r\nHost: " + host + "\r\n")
	if more != "" {
		b.WriteString(more + "\r\n\r\n")
	} else {
		b.WriteString("User-Agent: " + browser.UserAgent() + "\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n" +
			"Accept-Language: en-US,en;q=0.8\r\nAccept-Encoding: gzip, deflate\r\n")
		if c.post {
			edge := make([]byte, 16)
			_, _ = rand.Read(edge)
			b.WriteString("Content-Type: multipart/form-data; boundary=" + hex.EncodeToString(edge) + "\r\n")
		}
		b.WriteString("DNT: 1\r\nConnection: keep-alive\r\n\r\n")
	}
	if _, err := c.Conn.Write(append([]byte(b.String()), p[n:]...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *httpConn) Read(p []byte) (int, error) {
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
			return 0, errors.New("ssr: the server has not answered as http_simple does")
		}
	}
	if len(c.left) > 0 {
		n := copy(p, c.left)
		c.left = c.left[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *httpConn) CloseWrite() error { return wire.CloseWrite(c.Conn) }

// ---------- disguises that wait for an answer before the first data ----------

// knock sends hello instead of the first data and holds the data back until the server has answered.
type knock struct {
	net.Conn
	hello func() ([]byte, error)

	mu    sync.Mutex
	begun bool
	open  bool // the server has answered
	held  []byte
}

// send is Write; wrap says how data looks after the greeting.
func (k *knock) send(p []byte, wrap func(out, p []byte) []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.open {
		if _, err := k.Conn.Write(wrap(nil, p)); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	k.held = wrap(k.held, p)
	if !k.begun {
		k.begun = true
		b, err := k.hello()
		if err == nil {
			_, err = k.Conn.Write(b)
		}
		if err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// answered sends what was held back, after head.
func (k *knock) answered(head []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.open = true
	b := append(head, k.held...)
	k.held = nil
	if len(b) == 0 {
		return nil
	}
	_, err := k.Conn.Write(b)
	return err
}

func (k *knock) CloseWrite() error { return wire.CloseWrite(k.Conn) }

func randomHead() ([]byte, error) {
	b := random(nil, 4+mrand.IntN(96))
	return binary.LittleEndian.AppendUint32(b, ^crc32.ChecksumIEEE(b)), nil
}

type headConn struct{ knock }

func (c *headConn) Write(p []byte) (int, error) {
	return c.send(p, func(out, p []byte) []byte { return append(out, p...) })
}

func (c *headConn) Read(p []byte) (int, error) {
	if !c.done() {
		b := make([]byte, 4096)
		if _, err := c.Conn.Read(b); err != nil {
			return 0, err
		}
		if err := c.answered(nil); err != nil {
			return 0, err
		}
	}
	return c.Conn.Read(p)
}

func (k *knock) done() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.open
}

// ---------- tls1.2_ticket_auth: looks like TLS that goes on with an old session ----------

type ticket struct {
	s  *client
	id [32]byte
}

func (t *ticket) sign(b []byte) []byte { return mac(sha1.New, join(t.s.key, t.id[:]), b)[:10] }

func (t *ticket) conn(c net.Conn) net.Conn {
	return &ticketConn{knock: knock{Conn: c, hello: t.hello}, t: t}
}

func (t *ticket) hello() ([]byte, error) {
	b := binary.BigEndian.AppendUint32([]byte{3, 3}, uint32(time.Now().Unix()))
	b = random(b, 18)
	b = append(b, t.sign(b[2:])...)
	b = append(append(b, 32), t.id[:]...)
	b = append(b, 0x00, 0x1c, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0x14, 0xcc, 0x13, 0xc0, 0x0a, 0xc0, 0x14, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x9c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0x0a)
	b = append(b, 1, 0)

	host := t.s.c.ObfsParam
	if host == "" {
		host = t.s.c.Server.Name()
	}
	if n := len(host); n > 0 && host[n-1] >= '0' && host[n-1] <= '9' { // an address is not a name
		host = ""
	}
	host = pickHost(host)
	x := []byte{0xff, 0x01, 0x00, 0x01, 0x00}
	x = binary.BigEndian.AppendUint16(append(x, 0, 0), uint16(len(host)+5))
	x = binary.BigEndian.AppendUint16(x, uint16(len(host)+3))
	x = append(binary.BigEndian.AppendUint16(append(x, 0), uint16(len(host))), host...)
	x = append(x, 0, 0x17, 0, 0)
	size := 16 * (8 + mrand.IntN(17))
	x = random(binary.BigEndian.AppendUint16(append(x, 0, 0x23), uint16(size)), size)
	x = append(x, 0x00, 0x0d, 0x00, 0x16, 0x00, 0x14, 0x06, 0x01, 0x06, 0x03, 0x05, 0x01, 0x05, 0x03, 0x04, 0x01, 0x04, 0x03, 0x03, 0x01, 0x03, 0x03, 0x02, 0x01, 0x02, 0x03)
	x = append(x, 0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x75, 0x50, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x18)

	b = append(binary.BigEndian.AppendUint16(b, uint16(len(x))), x...)
	out := binary.BigEndian.AppendUint16([]byte{0x16, 3, 1}, uint16(len(b)+4))
	out = binary.BigEndian.AppendUint16(append(out, 1, 0), uint16(len(b)))
	return append(out, b...), nil
}

type ticketConn struct {
	knock
	t    *ticket
	left int // of the record that is being read
}

func record(out, p []byte) []byte {
	for len(p) > 0 {
		n := len(p)
		if n > 2048 {
			n = min(n, 100+mrand.IntN(4096))
		}
		out = binary.BigEndian.AppendUint16(append(out, 0x17, 3, 3), uint16(n))
		out = append(out, p[:n]...)
		p = p[n:]
	}
	return out
}

func (c *ticketConn) Write(p []byte) (int, error) { return c.send(p, record) }

var errTicket = errors.New("ssr: the server has not answered as tls1.2_ticket_auth does: is the password right?")

// greeting are the records of the server up to Finished: the last ten bytes sign everything before them.
func (c *ticketConn) greeting() error {
	var all []byte
	for {
		h := make([]byte, 5)
		if _, err := io.ReadFull(c.Conn, h); err != nil {
			return err
		}
		size := int(binary.BigEndian.Uint16(h[3:]))
		if size > 16<<10 || h[1] != 3 {
			return errTicket
		}
		b := make([]byte, size)
		if _, err := io.ReadFull(c.Conn, b); err != nil {
			return err
		}
		all = append(append(all, h...), b...)
		if len(all) < 11+32+1+32 {
			continue
		}
		if !bytes.Equal(all[33:43], c.t.sign(all[11:33])) {
			return errTicket
		}
		if n := len(all) - 10; h[0] == 0x16 && bytes.Equal(all[n:], c.t.sign(all[:n])) {
			break
		}
		if len(all) > 32<<10 {
			return errTicket
		}
	}
	b := random([]byte{0x14, 3, 3, 0, 1, 1, 0x16, 3, 3, 0, 0x20}, 22)
	return c.answered(append(b, c.t.sign(b)...))
}

func (c *ticketConn) Read(p []byte) (int, error) {
	if !c.done() {
		if err := c.greeting(); err != nil {
			return 0, err
		}
	}
	for c.left == 0 {
		var h [5]byte
		if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
			return 0, err
		}
		if h[0] != 0x17 || h[1] != 3 || h[2] != 3 {
			return 0, errTicket
		}
		c.left = int(binary.BigEndian.Uint16(h[3:]))
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}
