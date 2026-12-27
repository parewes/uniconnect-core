// Package hysteria2 is the Hysteria 2 client. The protocol is by the authors of Hysteria
// (https://v2.hysteria.network/docs/developers/Protocol/).
package hysteria2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/quicx"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

type Config struct {
	Server   uni.Target
	Password string
	TLS      tlsx.Config

	// Ports to change between ("20000-30000"); empty: always the port of Server.
	Ports          []string
	HopMin, HopMax time.Duration

	Obfs               string // "" | salamander | gecko
	ObfsPassword       string
	GeckoMin, GeckoMax int

	// Bandwidth of this device in bytes per second. With Up known to both sides the rate is fixed (Brutal), otherwise BBR
	// finds it.
	Up, Down   uint64
	BBRProfile string
}

const (
	statusOK    = 233
	requestTCP  = 0x401
	maxMessage  = 2048
	maxPadding  = 4096
	alphabet    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	window      = 8 << 20
	connWindow  = window * 5 / 2
	idleTimeout = 30 * time.Second
	keepAlive   = 10 * time.Second
)

type client struct {
	c      Config
	via    uni.Dialer
	ports  quicx.Ports
	shared quicx.Shared[*session]
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	fail := func(err error) (uni.Outbound, error) { return nil, fmt.Errorf("hysteria2: %w", err) }
	if c.TLS.Reality != nil {
		return fail(errors.New("REALITY does not work over QUIC"))
	}
	if err := c.TLS.Check(); err != nil {
		return fail(err)
	}
	if len(c.TLS.ALPN) == 0 {
		c.TLS.ALPN = []string{http3.NextProtoH3}
	}
	if c.TLS.ServerName == "" {
		c.TLS.ServerName = c.Server.Name()
	}
	if _, err := c.obfuscate(nil); err != nil {
		return fail(err)
	}
	if c.Obfs != "" && c.ObfsPassword == "" {
		return fail(errors.New("the obfuscation needs a password"))
	}
	p, err := quicx.ParsePorts(c.Ports)
	if err != nil {
		return fail(err)
	}
	if c.HopMin == 0 {
		c.HopMin = quicx.DefaultHop
	}
	c.HopMax = max(c.HopMin, c.HopMax)
	if c.HopMin < quicx.MinHop {
		return fail(fmt.Errorf("ports cannot change more often than every %s", quicx.MinHop))
	}
	h := &client{c: c, via: via, ports: p}
	h.shared.Open = h.open
	return h, nil
}

// session is a logged-in connection.
type session struct {
	*quicx.Conn
	udp     bool
	sockets quicx.Sockets
}

func randomText(from, to int) string {
	b := make([]byte, from+rand.IntN(to-from))
	for i := range b {
		b[i] = alphabet[rand.IntN(len(alphabet))]
	}
	return string(b)
}

func (h *client) open(ctx context.Context) (*session, error) {
	var pc uni.PacketConn
	var err error
	if len(h.ports) > 0 {
		pc, err = quicx.NewHopper(ctx, h.via, h.c.Server, h.ports, h.c.HopMin, h.c.HopMax)
	} else {
		pc, err = h.via.ListenUDP(ctx, h.c.Server)
	}
	if err != nil {
		return nil, err
	}
	if pc, err = h.c.obfuscate(pc); err != nil {
		return nil, err // checked in New
	}
	c, err := quicx.Dial(ctx, pc, h.c.Server, h.c.TLS.Standard(), quicx.Options{StreamWindow: window, ConnWindow: connWindow,
		IdleTimeout: idleTimeout, KeepAlive: keepAlive, Datagrams: true, Chrome: h.c.TLS.Fingerprint != "" && h.c.Obfs == ""})
	if err != nil {
		return nil, fmt.Errorf("hysteria2: %w", err)
	}
	s, err := h.login(ctx, c)
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("hysteria2: %w", err)
	}
	return s, nil
}

// login is an HTTP/3 request, so that to a stranger the server looks like a web server.
func (h *client) login(ctx context.Context, c *quicx.Conn) (*session, error) {
	req := (&http.Request{Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: "hysteria", Path: "/auth"}, Header: http.Header{}}).WithContext(ctx)
	req.Header.Set("Hysteria-Auth", h.c.Password)
	req.Header.Set("Hysteria-CC-RX", strconv.FormatUint(h.c.Down, 10))
	req.Header.Set("Hysteria-Padding", randomText(256, 2048))
	resp, err := (&http3.Transport{}).NewClientConn(c.Conn).RoundTrip(req)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != statusOK {
		return nil, fmt.Errorf("the server refused the password (HTTP %d)", resp.StatusCode)
	}
	s := &session{Conn: c}
	s.udp, _ = strconv.ParseBool(resp.Header.Get("Hysteria-UDP"))
	rate := h.c.Up
	limit := resp.Header.Get("Hysteria-CC-RX")
	if n, _ := strconv.ParseUint(limit, 10, 64); n > 0 {
		rate = min(rate, n)
	}
	if limit != "auto" && rate > 0 {
		c.UseBrutal(rate)
	} else if err := c.UseBBR(h.c.BBRProfile); err != nil {
		return nil, err
	}
	s.sockets.Mask, s.sockets.Send, s.sockets.Room = 0xffffffff, s.send, room
	go s.receive()
	return s, nil
}

func (h *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	s, err := h.shared.Get(ctx)
	if err != nil {
		return nil, err
	}
	c, err := s.Stream(ctx)
	if err != nil {
		return nil, err
	}
	addr, padding := to.String(), randomText(64, 512)
	b := quicvarint.Append(nil, requestTCP)
	b = append(quicvarint.Append(b, uint64(len(addr))), addr...)
	b = append(quicvarint.Append(b, uint64(len(padding))), padding...)
	return wire.NewHeadConn(c, b, skipResponse), nil
}

func readText(r io.Reader, most uint64) (string, error) {
	n, err := quicvarint.Read(quicvarint.NewReader(r))
	if err != nil {
		return "", err
	}
	if n > most {
		return "", errors.New("hysteria2: bad answer of the server")
	}
	b := make([]byte, n)
	_, err = io.ReadFull(r, b)
	return string(b), err
}

func skipResponse(r io.Reader) error {
	var status [1]byte
	if _, err := io.ReadFull(r, status[:]); err != nil {
		return err
	}
	message, err := readText(r, maxMessage)
	if err != nil {
		return err
	}
	if _, err = readText(r, maxPadding); err != nil {
		return err
	}
	if status[0] != 0 {
		return errors.New("hysteria2: the server could not connect: " + message)
	}
	return nil
}

// ---------- UDP: session, packet, piece, pieces, address, data in a datagram ----------

const packetHeader = 4 + 2 + 1 + 1

func room(f quicx.Fragment, size int) int {
	n := len(f.Peer.String())
	return size - packetHeader - quicvarint.Len(uint64(n)) - n
}

func (s *session) send(f quicx.Fragment) error {
	addr := f.Peer.String()
	b := make([]byte, 0, packetHeader+len(addr)+len(f.Data)+8)
	b = append(b, byte(f.Socket>>24), byte(f.Socket>>16), byte(f.Socket>>8), byte(f.Socket), byte(f.Packet>>8), byte(f.Packet), f.Index, f.Total)
	b = append(quicvarint.Append(b, uint64(len(addr))), addr...)
	return s.SendDatagram(append(b, f.Data...))
}

func parse(b []byte) (f quicx.Fragment, ok bool) {
	if len(b) < packetHeader {
		return
	}
	f.Socket = uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	f.Packet, f.Index, f.Total = uint16(b[4])<<8|uint16(b[5]), b[6], b[7]
	r := bytes.NewReader(b[packetHeader:])
	n, err := quicvarint.Read(r)
	if err != nil || n == 0 || n > uint64(r.Len()) {
		return
	}
	rest := b[len(b)-r.Len():]
	if f.Peer, err = uni.ParseTarget(string(rest[:n])); err != nil {
		return
	}
	f.Data = rest[n:]
	return f, true
}

func (s *session) receive() {
	for {
		b, err := s.ReceiveDatagram(s.Context())
		if err != nil {
			s.sockets.Stop(quicx.Error(err))
			return
		}
		if f, ok := parse(b); ok {
			s.sockets.Got(f)
		}
	}
}

func (h *client) ListenUDP(ctx context.Context, _ uni.Target) (uni.PacketConn, error) {
	s, err := h.shared.Get(ctx)
	if err != nil {
		return nil, err
	}
	if !s.udp {
		return nil, errors.New("hysteria2: the server does not carry UDP")
	}
	return s.sockets.New()
}

func (h *client) Close() error { return h.shared.Close() }
func (h *client) Reset()       { h.shared.Reset() }
