// Package openconnect is a client of the open side of Cisco AnyConnect: servers of ocserv and those that speak like it. It
// logs in with a name and a password over HTTPS and carries packets in the same TLS connection (CSTP). Written after the
// description of the protocol by the project OpenConnect (draft-mavrogiannopoulos-openconnect); no code is taken from there.
//
// Not here: DTLS, logins with a page in a browser (SAML), clients that a server downloads to check the computer.
package openconnect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/ipnet"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
)

type Config struct {
	Server             uni.Target
	TLS                tlsx.Config
	Username, Password string
	Group              string // the choice of the login form
	Path               string // "/" or the address of a group, "/staff"
	MTU                int
	Resolve            func(ctx context.Context, host string) ([]netip.Addr, error)
}

// servers let in only those who call themselves like this; it is what the program openconnect says
const agent = "Open AnyConnect VPN Agent v9.12"

type client struct {
	c   Config
	via uni.Dialer
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	if c.Username == "" {
		return nil, errors.New("openconnect: no name")
	}
	if c.Path == "" {
		c.Path = "/"
	}
	if !strings.HasPrefix(c.Path, "/") {
		return nil, fmt.Errorf("openconnect: bad path %q", c.Path)
	}
	c.TLS.ALPN = []string{"http/1.1"}
	if err := c.TLS.Check(); err != nil {
		return nil, fmt.Errorf("openconnect: %w", err)
	}
	x := &client{c, via}
	return ipnet.New(ipnet.Config{Name: "openconnect", Connect: x.connect, Resolve: c.Resolve}), nil
}

// ---------- the login ----------

type answer struct {
	Type    string `xml:"type,attr"`
	Opaque  opaque `xml:"opaque"`
	Token   string `xml:"session-token"`
	Session string `xml:"session-id"`
	Auth    struct {
		ID      string `xml:"id,attr"`
		Message string `xml:"message"`
		Error   string `xml:"error"`
		Form    form   `xml:"form"`
	} `xml:"auth"`
}

// opaque comes back to the server as it was.
type opaque struct {
	Attributes []xml.Attr `xml:",any,attr"`
	Inside     string     `xml:",innerxml"`
	there      bool
}

func (o *opaque) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type plain opaque
	o.there = true
	return d.DecodeElement((*plain)(o), &start)
}

type form struct {
	Action string `xml:"action,attr"`
	Inputs []struct {
		Name  string `xml:"name,attr"`
		Type  string `xml:"type,attr"`
		Value string `xml:"value,attr"`
	} `xml:"input"`
	Selects []struct {
		Name    string `xml:"name,attr"`
		Options []struct {
			Value string `xml:"value,attr"`
			Text  string `xml:",chardata"`
		} `xml:"option"`
	} `xml:"select"`
}

func escape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func say(kind, inside string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<config-auth client="vpn" type="` + kind + `"><version who="vpn">v9.12</version><device-id>linux-64</device-id>` + inside + `</config-auth>`
}

type door struct {
	conn    net.Conn
	r       *bufio.Reader
	host    string
	cookies map[string]string
}

func (x *client) open(ctx context.Context) (*door, error) {
	raw, err := x.via.DialTCP(ctx, x.c.Server)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	c, err := x.c.TLS.Client(ctx, raw)
	if !stop() && err == nil {
		err = context.Cause(ctx)
	}
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("TLS: %w", err)
	}
	host := x.c.Server.Host
	if x.c.TLS.ServerName != "" {
		host = x.c.TLS.ServerName
	}
	if host == "" {
		host = x.c.Server.IP.String()
	}
	if x.c.Server.Port != 443 {
		host = net.JoinHostPort(host, strconv.Itoa(int(x.c.Server.Port)))
	}
	return &door{conn: c, r: bufio.NewReaderSize(c, 32<<10), host: host, cookies: map[string]string{}}, nil
}

func (d *door) cookie() string {
	var list []string
	for k, v := range d.cookies {
		list = append(list, k+"="+v)
	}
	return strings.Join(list, "; ")
}

// post sends a part of the login and reads the answer.
func (d *door) post(path, body string) (*answer, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nAccept-Encoding: identity\r\nX-Transcend-Version: 1\r\nX-Aggregate-Auth: 1\r\nX-Support-HTTP-Auth: false\r\n", path, d.host, agent)
	if c := d.cookie(); c != "" {
		fmt.Fprintf(&b, "Cookie: %s\r\n", c)
	}
	fmt.Fprintf(&b, "Content-Type: application/xml; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	if _, err := io.WriteString(d.conn, b.String()); err != nil {
		return nil, err
	}
	res, err := http.ReadResponse(d.r, &http.Request{Method: "POST"})
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	text, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	for _, c := range res.Cookies() {
		if c.Value == "" || c.MaxAge < 0 {
			delete(d.cookies, c.Name)
		} else {
			d.cookies[c.Name] = c.Value
		}
	}
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return nil, &ipnet.Refused{Err: fmt.Errorf("the server does not let in: HTTP %d", res.StatusCode)}
	case res.StatusCode >= 300 && res.StatusCode < 400:
		return nil, &ipnet.Refused{Err: errors.New("the server sends to another address: " + res.Header.Get("Location"))}
	case res.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("the server has answered HTTP %d", res.StatusCode)
	}
	a := &answer{}
	if err := xml.Unmarshal(text, a); err != nil {
		return nil, errors.New("this does not look like a server of AnyConnect")
	}
	return a, nil
}

// fill answers the fields of a form.
func (x *client) fill(f *form) (inside, group string, err error) {
	var b strings.Builder
	for _, i := range f.Inputs {
		value := i.Value
		switch strings.ToLower(i.Type) {
		case "text":
			value = x.c.Username
		case "password":
			value = x.c.Password
		case "hidden":
		default:
			continue
		}
		if i.Name != "" && !strings.ContainsAny(i.Name, "<>&\"' /") {
			fmt.Fprintf(&b, "<%s>%s</%s>", i.Name, escape(value), i.Name)
		}
	}
	for _, s := range f.Selects {
		if len(s.Options) == 0 {
			continue
		}
		choice := ""
		for _, o := range s.Options {
			text := strings.TrimSpace(o.Text)
			if o.Value == "" {
				o.Value = text
			}
			if x.c.Group == "" && choice == "" || x.c.Group != "" && (x.c.Group == o.Value || x.c.Group == text) {
				choice = o.Value
			}
		}
		if choice == "" {
			return "", "", &ipnet.Refused{Err: fmt.Errorf("the server has no group %q", x.c.Group)}
		}
		group = choice
	}
	return b.String(), group, nil
}

// login brings the cookie that opens the tunnel.
func (x *client) login(ctx context.Context) (string, error) {
	d, err := x.open(ctx)
	if err != nil {
		return "", err
	}
	stop := context.AfterFunc(ctx, func() { _ = d.conn.Close() })
	defer stop()
	defer d.conn.Close()
	path := x.c.Path
	a, err := d.post(path, say("init", "<group-access>https://"+escape(d.host)+escape(path)+"</group-access>"))
	if err != nil {
		return "", err
	}
	for step := range 6 { // the name, the password, perhaps the group
		if a.Token != "" {
			return "webvpn=" + a.Token, nil
		}
		if a.Type == "complete" || a.Auth.ID == "success" {
			if v := d.cookies["webvpn"]; v != "" {
				return "webvpn=" + v, nil
			}
			return "", errors.New("the server has let in without a session")
		}
		if v := d.cookies["webvpn"]; v != "" && a.Type != "auth-request" {
			return "webvpn=" + v, nil
		}
		if a.Auth.Error != "" || a.Auth.ID == "failure" {
			return "", &ipnet.Refused{Err: errors.New("the server does not take the name and the password: " + strings.TrimSpace(a.Auth.Error+" "+a.Auth.Message))}
		}
		if len(a.Auth.Form.Inputs)+len(a.Auth.Form.Selects) == 0 {
			return "", &ipnet.Refused{Err: errors.New("the server wants a login that is not possible here: " + strings.TrimSpace(a.Auth.Message))}
		}
		if step > 0 && strings.Contains(strings.ToLower(a.Auth.Message), "fail") {
			return "", &ipnet.Refused{Err: errors.New("the server does not take the name and the password: " + strings.TrimSpace(a.Auth.Message))}
		}
		inside, group, err := x.fill(&a.Auth.Form)
		if err != nil {
			return "", err
		}
		reply := "<session-token/><session-id/>"
		if a.Session != "" {
			reply = "<session-token/><session-id>" + escape(a.Session) + "</session-id>"
		}
		if a.Opaque.there {
			var at strings.Builder
			for _, v := range a.Opaque.Attributes {
				fmt.Fprintf(&at, ` %s="%s"`, v.Name.Local, escape(v.Value))
			}
			reply += "<opaque" + at.String() + ">" + a.Opaque.Inside + "</opaque>"
		}
		reply += "<auth>" + inside + "</auth>"
		if group != "" {
			reply += "<group-select>" + escape(group) + "</group-select>"
		}
		if act := a.Auth.Form.Action; act != "" {
			base := &url.URL{Path: path}
			if u, err := base.Parse(act); err == nil && u.Path != "" { // only the way: the server stays the same
				path = u.RequestURI()
			}
		}
		if a, err = d.post(path, say("auth-reply", reply)); err != nil {
			return "", err
		}
	}
	return "", &ipnet.Refused{Err: errors.New("the server asks for more and more")}
}

// ---------- the tunnel ----------

const (
	kindData       = 0
	kindDPD        = 3
	kindDPDAnswer  = 4
	kindDisconnect = 5
	kindKeepalive  = 7
	kindCompressed = 8
	kindTerminate  = 9
)

type tunnel struct {
	conn        net.Conn
	r           *bufio.Reader
	set         ipnet.Settings
	dpd, keep   time.Duration
	deliver     func([]byte)
	write       sync.Mutex
	heard, said atomic.Int64
	done        chan struct{}
	once        sync.Once
	err         error
}

func (x *client) connect(ctx context.Context, deliver func([]byte)) (ipnet.Tunnel, error) {
	cookie, err := x.login(ctx)
	if err != nil {
		return nil, err
	}
	d, err := x.open(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = d.conn.Close() })
	t, err := x.tunnel(d, cookie)
	if !stop() && err == nil {
		err = context.Cause(ctx)
	}
	if err != nil {
		_ = d.conn.Close()
		return nil, err
	}
	t.deliver = deliver
	now := time.Now().UnixNano()
	t.heard.Store(now)
	t.said.Store(now)
	go t.receive()
	go t.watch()
	return t, nil
}

func (x *client) tunnel(d *door, cookie string) (*tunnel, error) {
	mtu := x.c.MTU
	if mtu == 0 {
		mtu = 1400
	}
	_, err := fmt.Fprintf(d.conn, "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nCookie: %s\r\nX-CSTP-Version: 1\r\nX-CSTP-Hostname: uniconnect\r\n"+
		"X-CSTP-Accept-Encoding: identity\r\nX-CSTP-Base-MTU: 1500\r\nX-CSTP-MTU: %d\r\nX-CSTP-Address-Type: IPv6,IPv4\r\nX-CSTP-Full-IPv6-Capability: true\r\n\r\n", d.host, agent, cookie, mtu)
	if err != nil {
		return nil, err
	}
	res, err := http.ReadResponse(d.r, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		why := res.Header.Get("X-Reason")
		if why == "" {
			why = res.Status
		}
		return nil, fmt.Errorf("the server does not open the tunnel: %s", why)
	}
	t := &tunnel{conn: d.conn, r: d.r, done: make(chan struct{})}
	h := res.Header
	add := func(s string) {
		s, _, _ = strings.Cut(strings.TrimSpace(s), "/")
		if a, err := netip.ParseAddr(s); err == nil {
			t.set.Addresses = append(t.set.Addresses, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		}
	}
	for _, name := range []string{"X-CSTP-Address", "X-CSTP-Address-IP6"} {
		for _, v := range h.Values(name) {
			add(v)
		}
	}
	number := func(name string) int { n, _ := strconv.Atoi(strings.TrimSpace(h.Get(name))); return n }
	if t.set.MTU = number("X-CSTP-MTU"); t.set.MTU == 0 || t.set.MTU > mtu {
		t.set.MTU = mtu
	}
	t.dpd, t.keep = time.Duration(number("X-CSTP-DPD"))*time.Second, time.Duration(number("X-CSTP-Keepalive"))*time.Second
	return t, nil
}

func (t *tunnel) Settings() ipnet.Settings { return t.set }
func (t *tunnel) Done() <-chan struct{}    { return t.done }
func (t *tunnel) Err() error {
	select {
	case <-t.done:
		return t.err
	default:
		return nil
	}
}

func (t *tunnel) end(err error) {
	t.once.Do(func() {
		t.err = err
		close(t.done)
		_ = t.conn.Close()
	})
}

func (t *tunnel) Close() error {
	select {
	case <-t.done:
		return nil
	default:
	}
	_ = t.conn.SetWriteDeadline(time.Now().Add(time.Second))
	_ = t.send(kindDisconnect, append([]byte{0xb0}, "the end"...)) // the server forgets the session at once
	t.end(net.ErrClosed)
	return nil
}

func (t *tunnel) send(kind byte, body []byte) error {
	b := make([]byte, 0, 8+len(body))
	b = append(b, 'S', 'T', 'F', 1)
	b = append(binary.BigEndian.AppendUint16(b, uint16(len(body))), kind, 0)
	t.write.Lock()
	defer t.write.Unlock()
	t.said.Store(time.Now().UnixNano())
	_, err := t.conn.Write(append(b, body...))
	return err
}

func (t *tunnel) Send(p []byte) error {
	err := t.send(kindData, p)
	if err != nil {
		t.end(err)
	}
	return err
}

func (t *tunnel) receive() {
	var head [8]byte
	b := make([]byte, 64<<10)
	for {
		if _, err := io.ReadFull(t.r, head[:]); err != nil {
			t.end(fmt.Errorf("the connection to the server is lost: %w", err))
			return
		}
		if !bytes.Equal(head[:4], []byte{'S', 'T', 'F', 1}) {
			t.end(errors.New("the server has sent something else than packets"))
			return
		}
		p := b[:binary.BigEndian.Uint16(head[4:])]
		if _, err := io.ReadFull(t.r, p); err != nil {
			t.end(err)
			return
		}
		t.heard.Store(time.Now().UnixNano())
		switch head[6] {
		case kindData:
			t.deliver(p)
		case kindDPD:
			_ = t.send(kindDPDAnswer, bytes.Clone(p))
		case kindDPDAnswer, kindKeepalive:
		case kindDisconnect, kindTerminate:
			why := ""
			if len(p) > 1 {
				why = ": " + strings.ToValidUTF8(string(p[1:]), "")
			}
			t.end(errors.New("the server has ended the session" + why))
			return
		case kindCompressed: // nobody has asked for it
		}
	}
}

// watch says that we are here and notices that the server is not any more.
func (t *tunnel) watch() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	every := t.keep
	if t.dpd > 0 && (every == 0 || t.dpd < every) {
		every = t.dpd
	}
	if every == 0 {
		every = 30 * time.Second
	}
	var asked time.Time
	for {
		select {
		case <-t.done:
			return
		case now := <-tick.C:
			quiet := now.Sub(time.Unix(0, t.heard.Load()))
			switch {
			case quiet < every:
				asked = time.Time{}
				if now.Sub(time.Unix(0, t.said.Load())) >= every {
					_ = t.send(kindKeepalive, nil)
				}
			case asked.IsZero():
				asked = now
				_ = t.send(kindDPD, []byte("here?"))
			case now.Sub(asked) > 15*time.Second:
				t.end(errors.New("the server does not answer"))
				return
			}
		}
	}
}
