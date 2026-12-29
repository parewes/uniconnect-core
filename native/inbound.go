package native

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

// Proxies for programs that are told to use one: SOCKS5 with UDP, and HTTP. "mixed" is both on one port: the first byte says
// which it is.

const (
	greetingTime = 30 * time.Second
	mostHead     = 64 << 10 // of a request to the HTTP proxy
	mostClients  = 4096
)

type proxyServer struct {
	o      proxyOptions
	key    string
	l      net.Listener
	ctx    context.Context
	cancel context.CancelFunc
	room   chan struct{}
}

func (o *proxyOptions) keyOf() string { return fmt.Sprint(o.Type, " ", o.Tag, " ", o.at, " ", o.Users) }

// setProxies opens what is new in the list and closes what is not in it any more. Ports that stay are not touched. After an
// error the caller puts the list before back.
func (c *Core) setProxies(list []proxyOptions) error {
	want := map[string]proxyOptions{}
	for _, o := range list {
		if _, twice := want[o.Tag]; twice {
			return fmt.Errorf("the inbound %q is there twice", o.Tag)
		}
		want[o.Tag] = o
	}
	for tag, p := range c.proxies {
		if o, ok := want[tag]; !ok || o.keyOf() != p.key {
			p.cancel()
			_ = p.l.Close()
			delete(c.proxies, tag)
		}
	}
	for _, o := range list {
		if c.proxies[o.Tag] != nil {
			continue
		}
		l, err := net.Listen("tcp", o.at.String())
		if err != nil {
			return fmt.Errorf("%s: %w", o.Tag, err)
		}
		p := &proxyServer{o: o, key: o.keyOf(), l: l, room: make(chan struct{}, mostClients)}
		p.ctx, p.cancel = context.WithCancel(c.ctx)
		c.proxies[o.Tag] = p
		c.wg.Go(func() { c.accept(p) })
	}
	return nil
}

func (c *Core) accept(p *proxyServer) {
	for {
		conn, err := p.l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			if !pause(p.ctx, 200*time.Millisecond) {
				return
			}
			continue
		}
		select {
		case p.room <- struct{}{}:
		default:
			c.log.often("clients", "too many connections to ", p.o.Tag, ", some are refused")
			_ = conn.Close()
			continue
		}
		go func() {
			defer func() { <-p.room }()
			defer conn.Close()
			stop := context.AfterFunc(c.ctx, func() { _ = conn.Close() })
			defer stop()
			if err := p.serve(c, conn.(*net.TCPConn)); err != nil && c.ctx.Err() == nil {
				c.log.debug(p.o.Tag, ": ", conn.RemoteAddr(), ": ", err)
			}
		}()
	}
}

func (p *proxyServer) known(user, password string) bool {
	if len(p.o.Users) == 0 {
		return true
	}
	ok := 0
	for _, u := range p.o.Users {
		ok |= subtle.ConstantTimeCompare([]byte(u.Username), []byte(user)) & subtle.ConstantTimeCompare([]byte(u.Password), []byte(password))
	}
	return ok == 1
}

// buffered is a connection whose beginning has been read into a buffer.
type buffered struct {
	socketConn
	r    *bufio.Reader
	head *io.LimitedReader // under r: a request without an end must not take all of the memory
}

func (c *buffered) Read(b []byte) (int, error) {
	if c.r != nil {
		if c.r.Buffered() > 0 {
			return c.r.Read(b)
		}
		c.r = nil
	}
	return c.socketConn.Read(b)
}

func (p *proxyServer) serve(c *Core, conn *net.TCPConn) error {
	_ = conn.SetReadDeadline(time.Now().Add(greetingTime))
	head := &io.LimitedReader{R: conn, N: mostHead}
	b := &buffered{socketConn{conn}, bufio.NewReaderSize(head, 4<<10), head}
	first, err := b.r.Peek(1)
	if err != nil {
		return err
	}
	from := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	if socks := first[0] == 5; socks && p.o.Type != "http" {
		return p.socks(c, b, from)
	} else if socks || p.o.Type == "socks" {
		return errors.New("this port speaks another protocol")
	}
	return p.http(c, b, from)
}

func (p *proxyServer) begin(c *Core, conn clientConn, kind string, from netip.AddrPort, to uni.Target) {
	a := arrival{client: conn, inbound: p.o.Tag, kind: kind, from: from, port: to.Port}
	if to.IP.IsValid() {
		a.to = netip.AddrPortFrom(to.IP, to.Port)
	} else {
		a.domain = route.Host(to.Host)
	}
	c.handle(a)
}

// ---------- SOCKS5 (RFC 1928, 1929) ----------

func (p *proxyServer) socks(c *Core, conn *buffered, from netip.AddrPort) error {
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return err
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	want := byte(0)
	if len(p.o.Users) > 0 {
		want = 2
	}
	if bytes.IndexByte(methods, want) < 0 {
		_, _ = conn.Write([]byte{5, 0xff})
		return errors.New("socks: the program does not know the way to say who it is")
	}
	if _, err := conn.Write([]byte{5, want}); err != nil {
		return err
	}
	if want == 2 {
		var fields [2]string
		if _, err := io.ReadFull(conn, head[:1]); err != nil {
			return err
		}
		for i := range fields {
			if _, err := io.ReadFull(conn, head[:1]); err != nil {
				return err
			}
			s := make([]byte, head[0])
			if _, err := io.ReadFull(conn, s); err != nil {
				return err
			}
			fields[i] = string(s)
		}
		if !p.known(fields[0], fields[1]) {
			_, _ = conn.Write([]byte{1, 1})
			return errors.New("socks: wrong name or password")
		}
		if _, err := conn.Write([]byte{1, 0}); err != nil {
			return err
		}
	}
	var ask [3]byte
	if _, err := io.ReadFull(conn, ask[:]); err != nil {
		return err
	}
	to, err := readSocksAddress(conn)
	if err != nil {
		return err
	}
	const connect, associate = 1, 3
	switch ask[1] {
	case connect:
		if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Time{})
		p.begin(c, conn, "socks", from, to)
		return nil
	case associate:
		return p.associate(c, conn, from)
	}
	_, _ = conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
	return fmt.Errorf("socks: the command %d is not known", ask[1])
}

func readSocksAddress(r io.Reader) (uni.Target, error) {
	var kind [1]byte
	if _, err := io.ReadFull(r, kind[:]); err != nil {
		return uni.Target{}, err
	}
	size := 0
	switch kind[0] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		if _, err := io.ReadFull(r, kind[:]); err != nil {
			return uni.Target{}, err
		}
		if size = -int(kind[0]); size == 0 {
			return uni.Target{}, errors.New("socks: an empty name")
		}
	default:
		return uni.Target{}, errors.New("socks: unknown kind of address")
	}
	b := make([]byte, max(size, -size)+2)
	if _, err := io.ReadFull(r, b); err != nil {
		return uni.Target{}, err
	}
	host, port := b[:len(b)-2], binary.BigEndian.Uint16(b[len(b)-2:])
	if size < 0 {
		return uni.NewTarget(string(host), port), nil
	}
	ip, _ := netip.AddrFromSlice(host)
	return uni.Target{IP: ip.Unmap(), Port: port}, nil
}

func writeSocksAddress(b []byte, a netip.AddrPort) []byte {
	kind := byte(1)
	if a.Addr().Is6() {
		kind = 4
	}
	b = append(append(b, kind), a.Addr().AsSlice()...)
	return binary.BigEndian.AppendUint16(b, a.Port())
}

// associate opens a port for packets that lives as long as the connection.
func (p *proxyServer) associate(c *Core, conn *buffered, from netip.AddrPort) error {
	local := conn.LocalAddr().(*net.TCPAddr).AddrPort()
	at := netip.AddrPortFrom(local.Addr().Unmap(), 0)
	pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(at))
	if err != nil {
		_, _ = conn.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return err
	}
	defer pc.Close()
	open := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	if _, err := conn.Write(writeSocksAddress([]byte{5, 0, 0}, netip.AddrPortFrom(open.Addr().Unmap(), open.Port()))); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Time{})
	go func() { // the connection says nothing any more, its end is the end of the port
		_, _ = io.Copy(io.Discard, conn)
		_ = pc.Close()
	}()
	b := make([]byte, 64<<10)
	for {
		n, at, err := pc.ReadFromUDPAddrPort(b)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue // about a packet that did not reach the program
		}
		at = netip.AddrPortFrom(at.Addr().Unmap(), at.Port())
		if at.Addr() != from.Addr() || n < 4 || b[2] != 0 { // of somebody else, or a piece of a packet: nobody sends them
			continue
		}
		r := bytes.NewReader(b[3:n])
		to, err := readSocksAddress(r)
		if err != nil {
			continue
		}
		p.packet(c, pc, at, to, append([]byte(nil), b[n-r.Len():n]...))
	}
}

func (p *proxyServer) packet(c *Core, pc *net.UDPConn, at netip.AddrPort, to uni.Target, data []byte) {
	reply := func(data []byte, from, _ netip.AddrPort) {
		_, _ = pc.WriteToUDPAddrPort(append(writeSocksAddress(make([]byte, 3, 32+len(data)), from), data...), at)
	}
	s := c.state.Load()
	if to.Port == 53 && isQuestion(data) && s.policy.hijacks() && to.IP.IsValid() {
		c.ask(data, p.o.Tag, at, func(out []byte) { reply(out, netip.AddrPortFrom(to.IP, 53), at) })
		return
	}
	// every port of ours has its own table: two programs may have got the same port one after another
	who := socketOf{from: at, inbound: p.o.Tag, kind: "socks", reply: reply}
	if to.IP.IsValid() {
		c.udp.handle(data, who, netip.AddrPortFrom(to.IP, to.Port))
		return
	}
	go func() { // the packets of a program go on to an address, so the name is needed now
		ctx, cancel := context.WithTimeout(c.ctx, questionTimeout)
		defer cancel()
		host := route.Host(to.Host)
		x := &asked{Conn: route.Conn{Network: "udp", Inbound: p.o.Tag, Domain: host, Port: to.Port}, from: at}
		x.owner = func() (string, uint32) { return c.programOf("udp", at, netip.AddrPort{}) }
		list, err := s.policy.addresses(ctx, s, x, host, s.policy.decide(ctx, s, x).Decision)
		if err != nil || len(list) == 0 {
			c.log.often("udp "+host, "dns ", host, ": ", err)
			return
		}
		who.domain = host
		c.udp.handle(data, who, netip.AddrPortFrom(list[0], to.Port))
	}()
}

// ---------- HTTP ----------

func (p *proxyServer) http(c *Core, conn *buffered, from netip.AddrPort) error {
	for {
		conn.head.N = mostHead
		req, err := http.ReadRequest(conn.r)
		conn.head.N = math.MaxInt64 // the body may be as long as it likes
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return err
		}
		if !p.allowed(req) {
			_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"UniConnect\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return errors.New("http: wrong name or password")
		}
		if req.Method == http.MethodConnect {
			to, err := uni.ParseTarget(req.Host)
			if err != nil {
				_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
				return err
			}
			if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
				return err
			}
			_ = conn.SetReadDeadline(time.Time{})
			p.begin(c, conn, "http", from, to)
			return nil
		}
		again, err := p.forward(c, conn, req, from)
		if err != nil || !again {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
	}
}

func (p *proxyServer) allowed(req *http.Request) bool {
	if len(p.o.Users) == 0 {
		return true
	}
	kind, value, _ := strings.Cut(req.Header.Get("Proxy-Authorization"), " ")
	if !strings.EqualFold(kind, "basic") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return false
	}
	user, password, _ := strings.Cut(string(raw), ":")
	return p.known(user, password)
}

// ofProxy are the fields between the program and us, not between it and the site (RFC 9110, 7.6.1).
var ofProxy = []string{"Proxy-Authorization", "Proxy-Connection", "Proxy-Authenticate", "Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding"}

// forward sends one request without encryption on: "GET http://example.com/ HTTP/1.1".
func (p *proxyServer) forward(c *Core, conn *buffered, req *http.Request, from netip.AddrPort) (again bool, err error) {
	answer := func(code int, text string) {
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", code, http.StatusText(code), len(text), text)
	}
	if req.URL.Host == "" || req.URL.Scheme != "http" {
		answer(http.StatusBadRequest, "this is a proxy")
		return false, errors.New("http: not a request to a proxy")
	}
	port := uint64(80)
	if s := req.URL.Port(); s != "" {
		if port, err = strconv.ParseUint(s, 10, 16); err != nil {
			answer(http.StatusBadRequest, "bad port")
			return false, err
		}
	}
	to := uni.NewTarget(req.URL.Hostname(), uint16(port))
	_ = conn.SetReadDeadline(time.Time{})
	if upgrade := req.Header.Get("Upgrade"); upgrade != "" { // WebSocket: after the answer it is not HTTP any more
		var head bytes.Buffer
		for _, h := range []string{"Proxy-Authorization", "Proxy-Connection"} {
			req.Header.Del(h)
		}
		if err := req.Write(&head); err != nil {
			return false, err
		}
		p.begin(c, &replayed{clientConn: conn, first: head.Bytes()}, "http", from, to)
		return false, nil
	}
	keep := !req.Close && !strings.EqualFold(req.Header.Get("Proxy-Connection"), "close")
	for _, h := range ofProxy {
		req.Header.Del(h)
	}
	req.RequestURI = ""
	// The other end of the pipe goes the way of every connection: rules, servers, counters.
	near, far := pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.begin(c, far, "http", from, to)
	}()
	defer func() {
		_ = near.Close()
		<-done
	}()
	stop := context.AfterFunc(c.ctx, func() { _ = near.Close() })
	defer stop()
	sent := make(chan error, 1)
	go func() {
		w := bufio.NewWriter(near)
		req.Close = true
		err := req.Write(w)
		if err == nil {
			err = w.Flush()
		}
		sent <- err
	}()
	r := bufio.NewReader(near)
	for {
		resp, err := http.ReadResponse(r, req)
		if err != nil {
			answer(http.StatusBadGateway, "the site does not answer")
			return false, err
		}
		informational := resp.StatusCode >= 100 && resp.StatusCode < 200
		for _, h := range []string{"Connection", "Keep-Alive", "Proxy-Connection"} {
			resp.Header.Del(h)
		}
		if resp.ContentLength < 0 && !informational {
			if req.ProtoMinor == 0 {
				keep = false
			} else if resp.Body != http.NoBody {
				resp.TransferEncoding = []string{"chunked"} // the site has said where the end is by closing, the program stays with us
			}
		}
		resp.Close = !keep && !informational
		resp.ProtoMajor, resp.ProtoMinor = 1, 1 // it is our answer: an old site must not make the program take us for as old
		if err := resp.Write(conn); err != nil {
			return false, err
		}
		_ = resp.Body.Close()
		if !informational {
			break
		}
	}
	// The next request may begin when the whole body of this one has been read. The program has been told that the connection
	// stays, so it is not closed at once: the end of the body may be a moment later than the answer.
	select {
	case err = <-sent:
	case <-time.After(time.Second):
		return false, nil
	}
	return keep && err == nil, err
}

// pipe is a connection inside of the program. Both ends can be closed for writing alone.
func pipe() (near net.Conn, far clientConn) {
	a, b := net.Pipe()
	return a, &pipeEnd{b}
}

type pipeEnd struct{ net.Conn }

func (p *pipeEnd) CloseWrite() error { return p.Conn.Close() } // the answer is over
func (p *pipeEnd) Abort()            { _ = p.Conn.Close() }

// ---------- questions in the way of the API ----------

// query answers a question like a program would ask it.
func (c *Core) query(ctx context.Context, name string, typ uint16) (*mdns.Msg, error) {
	s := c.state.Load()
	q := question(name, typ)
	r, _, err := s.policy.answer(ctx, s, q, &asked{Conn: route.Conn{Domain: route.Host(name)}})
	return r, err
}
