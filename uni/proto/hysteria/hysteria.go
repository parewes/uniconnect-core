// Package hysteria is the client of the first version of Hysteria (https://github.com/apernet/hysteria, 1.x). New servers
// should have version 2.
package hysteria

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"sync/atomic"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/quicx"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

type Config struct {
	Server uni.Target
	Auth   []byte
	TLS    tlsx.Config

	Ports          []string // to change between, as in Hysteria 2
	HopMin, HopMax time.Duration

	Up, Down uint64 // bytes per second; this version cannot do without them
	Obfs     string // a password
	WeChat   bool   // packets that look like a video call
}

const (
	version    = 3
	window     = 8 << 20
	connWindow = window * 5 / 2
	keepAlive  = 10 * time.Second
	idle       = 30 * time.Second
)

type client struct {
	c      Config
	via    uni.Dialer
	ports  quicx.Ports
	shared quicx.Shared[*session]
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	fail := func(err error) (uni.Outbound, error) { return nil, fmt.Errorf("hysteria: %w", err) }
	if c.Up == 0 || c.Down == 0 {
		return fail(errors.New("the speeds (up, down) are not set"))
	}
	if c.TLS.Reality != nil {
		return fail(errors.New("REALITY does not work over QUIC"))
	}
	if err := c.TLS.Check(); err != nil {
		return fail(err)
	}
	if len(c.TLS.ALPN) == 0 {
		c.TLS.ALPN = []string{"hysteria"}
	}
	if c.TLS.ServerName == "" {
		c.TLS.ServerName = c.Server.Name()
	}
	if len(c.Auth) > 0xffff {
		return fail(errors.New("the password is too long"))
	}
	p, err := quicx.ParsePorts(c.Ports)
	if err != nil {
		return fail(err)
	}
	if c.HopMin == 0 {
		c.HopMin = 10 * time.Second
	}
	c.HopMin = max(c.HopMin, quicx.MinHop)
	c.HopMax = max(c.HopMin, c.HopMax)
	h := &client{c: c, via: via, ports: p}
	h.shared.Open = h.open
	return h, nil
}

type session struct {
	*quicx.Conn
	sockets quicx.Sockets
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
	if h.c.Obfs != "" || h.c.WeChat {
		o := &obfs{PacketConn: pc, key: []byte(h.c.Obfs), video: h.c.WeChat}
		o.number.Store(mrand.Uint32() & 0xffff)
		pc = o
	}
	c, err := quicx.Open(ctx, pc, h.c.Server, &h.c.TLS, quicx.Options{StreamWindow: window, ConnWindow: connWindow, IdleTimeout: idle, KeepAlive: keepAlive, Datagrams: true})
	if err != nil {
		return nil, fmt.Errorf("hysteria: %w", err)
	}
	if err = h.login(ctx, c); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("hysteria: %w", err)
	}
	s := &session{Conn: c}
	s.sockets.Mask, s.sockets.Send, s.sockets.Room = 0xffffffff, s.send, room
	go s.receive()
	return s, nil
}

func (h *client) login(ctx context.Context, c *quicx.Conn) error {
	x, err := c.Stream(ctx)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = x.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	b := binary.BigEndian.AppendUint64([]byte{version}, h.c.Up)
	b = binary.BigEndian.AppendUint64(b, h.c.Down)
	b = append(binary.BigEndian.AppendUint16(b, uint16(len(h.c.Auth))), h.c.Auth...)
	if _, err = x.Write(b); err != nil {
		return err
	}
	var a [1 + 8 + 8]byte
	if _, err = io.ReadFull(x, a[:]); err != nil {
		return err
	}
	text, err := readText(x)
	if err != nil {
		return err
	}
	if a[0] != 1 {
		return errors.New("the server refuses: " + text)
	}
	c.UseBrutal(binary.BigEndian.Uint64(a[9:])) // what the server is ready to receive
	return nil                                  // the stream stays open
}

func readText(r io.Reader) (string, error) {
	var n [2]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return "", err
	}
	b := make([]byte, binary.BigEndian.Uint16(n[:]))
	_, err := io.ReadFull(r, b)
	return string(b), err
}

func appendTarget(b []byte, to uni.Target) []byte {
	name := to.Name()
	b = append(binary.BigEndian.AppendUint16(b, uint16(len(name))), name...)
	return binary.BigEndian.AppendUint16(b, to.Port)
}

// answer to a request: 1 if it is good, the number of the UDP socket, a text.
func answer(r io.Reader) (id uint32, err error) {
	var a [5]byte
	if _, err = io.ReadFull(r, a[:]); err != nil {
		return
	}
	text, err := readText(r)
	if err == nil && a[0] != 1 {
		err = errors.New("hysteria: the server could not connect: " + text)
	}
	return binary.BigEndian.Uint32(a[1:]), err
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
	return wire.NewHeadConn(c, appendTarget([]byte{0}, to), func(r io.Reader) error { _, err := answer(r); return err }), nil
}

func (h *client) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	s, err := h.shared.Get(ctx)
	if err != nil {
		return nil, err
	}
	c, err := s.Stream(ctx)
	if err != nil {
		return nil, err
	}
	var id uint32
	if err = wire.Handshake(ctx, c, func() error {
		// Hysteria itself looks only at the packets, but sing-box sends them to a name only if it is told here
		if _, err := c.Write(appendTarget([]byte{1}, first)); err != nil {
			return err
		}
		id, err = answer(c)
		return err
	}); err != nil {
		return nil, err
	}
	pc, err := s.sockets.Named(id)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	x := &socket{PacketConn: pc, c: c}
	go func() { // the socket lives as long as its stream
		_, _ = io.Copy(io.Discard, c)
		_ = x.Close()
	}()
	return x, nil
}

type socket struct {
	uni.PacketConn
	c net.Conn
}

func (s *socket) Close() error { return errors.Join(s.PacketConn.Close(), s.c.Close()) }

func (h *client) Close() error { return h.shared.Close() }
func (h *client) Reset()       { h.shared.Reset() }

// ---------- UDP ----------

func room(f quicx.Fragment, size int) int {
	return size - (4 + 2 + len(f.Peer.Name()) + 2 + 2 + 1 + 1 + 2)
}

func (s *session) send(f quicx.Fragment) error {
	b := appendTarget(binary.BigEndian.AppendUint32(nil, f.Socket), f.Peer)
	b = append(binary.BigEndian.AppendUint16(b, f.Packet), f.Index, f.Total)
	return s.SendDatagram(append(binary.BigEndian.AppendUint16(b, uint16(len(f.Data))), f.Data...))
}

func parse(b []byte) (f quicx.Fragment, ok bool) {
	if len(b) < 6 {
		return
	}
	f.Socket = binary.BigEndian.Uint32(b)
	n := int(binary.BigEndian.Uint16(b[4:]))
	if b = b[6:]; len(b) < n+8 {
		return
	}
	f.Peer = uni.NewTarget(string(b[:n]), binary.BigEndian.Uint16(b[n:]))
	b = b[n+2:]
	f.Packet, f.Index, f.Total = binary.BigEndian.Uint16(b), b[2], b[3]
	f.Data = b[6:]
	return f, len(f.Data) == int(binary.BigEndian.Uint16(b[4:]))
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

// ---------- disguise ----------

// obfs mixes the packets with a key that changes every time, and may put the header of a video call in front.
type obfs struct {
	uni.PacketConn
	key    []byte
	video  bool
	number atomic.Uint32
}

const (
	salt      = 16
	videoSize = 13
)

func (o *obfs) mix(out, in, salt []byte) []byte {
	key := sha256.Sum256(append(append(make([]byte, 0, len(o.key)+len(salt)), o.key...), salt...))
	for i, x := range in {
		out = append(out, x^key[i%len(key)])
	}
	return out
}

func (o *obfs) WriteTo(p []byte, to uni.Target) (int, error) {
	b := make([]byte, 0, videoSize+salt+len(p))
	if o.video {
		b = binary.BigEndian.AppendUint32(append(b, 0xa1, 0x08), o.number.Add(1))
		b = append(b, 0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30)
	}
	if len(o.key) == 0 {
		b = append(b, p...)
	} else {
		at := len(b)
		b = b[:at+salt]
		_, _ = rand.Read(b[at:])
		b = o.mix(b, p, b[at:])
	}
	if _, err := o.PacketConn.WriteTo(b, to); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (o *obfs) ReadFrom(p []byte) (int, uni.Target, error) {
	b := make([]byte, len(p)+videoSize+salt)
	for {
		n, from, err := o.PacketConn.ReadFrom(b)
		if err != nil {
			return 0, from, err
		}
		x := b[:n]
		if o.video {
			if len(x) <= videoSize {
				continue
			}
			x = x[videoSize:]
		}
		if len(o.key) == 0 {
			return copy(p, x), from, nil
		}
		if len(x) <= salt {
			continue
		}
		return copy(p, o.mix(x[salt:salt], x[salt:], x[:salt])), from, nil
	}
}
