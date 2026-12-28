// Package tuic is the TUIC v5 client (https://github.com/EAimTY/tuic, the protocol by its authors).
package tuic

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/apernet/quic-go"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/quicx"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

type Config struct {
	Server     uni.Target
	ID         string
	Password   string
	TLS        tlsx.Config
	Congestion string // bbr | cubic | new_reno
	UDPStreams bool   // udp_relay_mode "quic": a stream per packet instead of datagrams, nothing is lost
	EarlyData  bool   // 0-RTT when reconnecting. A handshake like that of a browser (TLS.Fingerprint) never uses it
	Heartbeat  time.Duration
}

const (
	version = 5

	commandAuth       = 0
	commandConnect    = 1
	commandPacket     = 2
	commandDissociate = 3
	commandHeartbeat  = 4

	noAddress    = 0xff
	packetHeader = 2 + 2 + 2 + 1 + 1 + 2
)

type client struct {
	c      Config
	id     [16]byte
	via    uni.Dialer
	tls    *tls.Config // the same for all connections: it keeps the session that 0-RTT resumes
	shared quicx.Shared[*session]
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	fail := func(err error) (uni.Outbound, error) { return nil, fmt.Errorf("tuic: %w", err) }
	id, err := wire.UUID(c.ID)
	if err != nil {
		return fail(err)
	}
	if c.TLS.Reality != nil {
		return fail(errors.New("REALITY does not work over QUIC"))
	}
	if err := c.TLS.Check(); err != nil {
		return fail(err)
	}
	if len(c.TLS.ALPN) == 0 {
		c.TLS.ALPN = []string{"h3"}
	}
	if c.TLS.ServerName == "" {
		c.TLS.ServerName = c.Server.Name()
	}
	switch c.Congestion {
	case "", "cubic", "new_reno", "bbr":
	default:
		return fail(fmt.Errorf("unknown congestion control %q", c.Congestion))
	}
	if c.Heartbeat <= 0 {
		c.Heartbeat = 10 * time.Second
	}
	t := &client{c: c, id: id, via: via}
	t.tls = t.c.TLS.Standard()
	if c.EarlyData {
		t.tls.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	}
	t.shared.Open = t.open
	return t, nil
}

type session struct {
	*quicx.Conn
	sockets quicx.Sockets
}

func (t *client) open(ctx context.Context) (*session, error) {
	pc, err := t.via.ListenUDP(ctx, t.c.Server)
	if err != nil {
		return nil, err
	}
	o := quicx.Options{Datagrams: true, EarlyData: t.c.EarlyData, Chrome: t.c.TLS.Fingerprint != ""}
	if t.c.UDPStreams {
		o.UniStreams = 1 << 60
	}
	cfg := t.tls
	if t.c.TLS.ECH != nil {
		if cfg, err = t.c.TLS.Hidden(ctx); err != nil {
			_ = pc.Close()
			return nil, fmt.Errorf("tuic: %w", err)
		}
		cfg.ClientSessionCache = t.tls.ClientSessionCache
	}
	c, err := quicx.Dial(ctx, pc, t.c.Server, cfg, o)
	if err != nil {
		t.c.TLS.Refused(err)
		return nil, fmt.Errorf("tuic: %w", err)
	}
	if t.c.Congestion == "bbr" { // for the others the control of the library is fine
		_ = c.UseBBR("") // the standard profile: no error
	}
	s := &session{Conn: c}
	s.sockets.Mask, s.sockets.Room = 0xffff, room
	s.sockets.Closed = func(id uint32) { _ = s.command([]byte{version, commandDissociate, byte(id >> 8), byte(id)}) }
	if t.c.UDPStreams {
		s.sockets.Send = func(f quicx.Fragment) error { return s.command(pack(f)) }
		go s.receiveStreams()
	} else {
		s.sockets.Send = func(f quicx.Fragment) error { return s.SendDatagram(pack(f)) }
	}
	go t.login(s)
	go s.receive()
	go s.heartbeat(t.c.Heartbeat)
	return s, nil
}

// login does not wait for an answer, there is none: with a wrong password the server closes the connection.
func (t *client) login(s *session) {
	select { // with 0-RTT the keys are not there yet
	case <-s.HandshakeComplete():
	case <-s.Context().Done():
		return
	}
	if _, err := s.NextConnection(s.Context()); err != nil { // needed if the server has refused 0-RTT, harmless otherwise
		return
	}
	state := s.ConnectionState().TLS
	token, err := state.ExportKeyingMaterial(string(t.id[:]), []byte(t.c.Password), 32)
	if err == nil {
		err = s.command(append(append([]byte{version, commandAuth}, t.id[:]...), token...))
	}
	if err != nil {
		_ = s.Close()
	}
}

// command goes in a stream of its own.
func (s *session) command(b []byte) error {
	st, err := s.OpenUniStream()
	if err != nil {
		return err
	}
	if _, err = st.Write(b); err != nil {
		return err
	}
	return st.Close()
}

func (s *session) heartbeat(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-s.Context().Done():
			return
		case <-t.C:
			if err := s.SendDatagram([]byte{version, commandHeartbeat}); err != nil {
				_ = s.Close()
				return
			}
		}
	}
}

func (t *client) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	b, err := wire.AppendHostPort([]byte{version, commandConnect}, wire.TUIC, to)
	if err != nil {
		return nil, err
	}
	s, err := t.shared.Get(ctx)
	if err != nil {
		return nil, err
	}
	c, err := s.Stream(ctx)
	if err != nil {
		return nil, err
	}
	return wire.NewHeadConn(c, b, nil), nil
}

func (t *client) ListenUDP(ctx context.Context, _ uni.Target) (uni.PacketConn, error) {
	s, err := t.shared.Get(ctx)
	if err != nil {
		return nil, err
	}
	return s.sockets.New()
}

func (t *client) Close() error { return t.shared.Close() }
func (t *client) Reset()       { t.shared.Reset() }

// ---------- UDP ----------

func appendPeer(b []byte, f quicx.Fragment) []byte {
	if f.Index > 0 {
		return append(b, noAddress)
	}
	out, err := wire.AppendHostPort(b, wire.TUIC, f.Peer)
	if err != nil {
		return append(b, noAddress) // the server drops it
	}
	return out
}

func room(f quicx.Fragment, size int) int {
	f.Index = 0 // the first piece has the longest header
	return size - packetHeader - len(appendPeer(nil, f))
}

func pack(f quicx.Fragment) []byte {
	b := make([]byte, 0, packetHeader+260+len(f.Data))
	b = binary.BigEndian.AppendUint16(append(b, version, commandPacket), uint16(f.Socket))
	b = append(binary.BigEndian.AppendUint16(b, f.Packet), f.Total, f.Index)
	b = binary.BigEndian.AppendUint16(b, uint16(len(f.Data)))
	return append(appendPeer(b, f), f.Data...)
}

func parse(b []byte) (f quicx.Fragment, ok bool) {
	if len(b) <= packetHeader || b[0] != version || b[1] != commandPacket {
		return
	}
	f.Socket, f.Packet = uint32(binary.BigEndian.Uint16(b[2:])), binary.BigEndian.Uint16(b[4:])
	f.Total, f.Index = b[6], b[7]
	size := int(binary.BigEndian.Uint16(b[8:]))
	rest := b[packetHeader:]
	if rest[0] == noAddress {
		rest = rest[1:]
	} else {
		r := bytes.NewReader(rest)
		var err error
		if f.Peer, err = wire.ReadHostPort(r, wire.TUIC); err != nil {
			return
		}
		rest = rest[len(rest)-r.Len():]
	}
	f.Data = rest
	return f, len(rest) == size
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

func (s *session) receiveStreams() {
	for {
		st, err := s.AcceptUniStream(s.Context())
		if errors.Is(err, quic.Err0RTTRejected) {
			if _, err = s.NextConnection(s.Context()); err == nil {
				continue
			}
		}
		if err != nil {
			return // receive sees the same and stops the sockets
		}
		go func(st *quic.ReceiveStream) {
			_ = st.SetReadDeadline(time.Now().Add(10 * time.Second))
			b, err := io.ReadAll(io.LimitReader(st, packetHeader+300+0xffff))
			st.CancelRead(0)
			if f, ok := parse(b); ok && err == nil {
				s.sockets.Got(f)
			}
		}(st)
	}
}
