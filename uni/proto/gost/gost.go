// Package gost is the client of the relay protocol of gost 3 (https://gost.run): one request, then the data. Packets of UDP
// need a connection for every address they go to.
package gost

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/stream"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

type Config struct {
	Server   uni.Target
	Username string
	Password string
	Stream   stream.Config
}

const (
	version = 1
	connect = 1
	withUDP = 0x80 // a flag of the command

	featureUser    = 1
	featureAddress = 2
	featureNetwork = 4
)

type relay struct {
	user []byte // the feature, if there is a user
	s    *stream.Stream
}

func New(c Config, via uni.Dialer) (uni.Outbound, error) {
	if len(c.Username) > 255 || len(c.Password) > 255 {
		return nil, errors.New("gost: the name or the password is too long")
	}
	s, err := stream.New(c.Stream, via, c.Server)
	if err != nil {
		return nil, fmt.Errorf("gost: %w", err)
	}
	r := &relay{s: s}
	if c.Username != "" || c.Password != "" {
		b := append([]byte{byte(len(c.Username))}, c.Username...)
		r.user = feature(nil, featureUser, append(append(b, byte(len(c.Password))), c.Password...))
	}
	return r, nil
}

func feature(to []byte, kind byte, b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(append(to, kind), uint16(len(b))), b...)
}

func (r *relay) open(ctx context.Context, udp bool, to uni.Target) (net.Conn, error) {
	addr, err := wire.AppendHostPort(nil, wire.Socks, to)
	if err != nil {
		return nil, err
	}
	command, network := byte(connect), []byte{0, 0}
	if udp {
		command, network[1] = connect|withUDP, 1
	}
	b := feature(feature(append([]byte{version, command, 0, 0}, r.user...), featureAddress, addr), featureNetwork, network)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-4))
	c, err := r.s.Dial(ctx)
	if err != nil {
		return nil, fmt.Errorf("gost: %w", err)
	}
	// the server may keep its answer until it has data to send with it, so nobody can wait for it here
	return wire.NewHeadConn(c, b, answer), nil
}

type refusal byte

func (r refusal) Error() string {
	text := map[refusal]string{1: "bad request", 2: "wrong name or password", 3: "forbidden", 4: "timeout", 5: "not available", 6: "the host cannot be reached",
		7: "the network cannot be reached", 8: "an error inside of the server"}[r]
	return fmt.Sprintf("gost: the server refuses (%d): %s", byte(r), text)
}

func answer(from io.Reader) error {
	var h [4]byte
	if _, err := io.ReadFull(from, h[:]); err != nil {
		return err
	}
	if h[0] != version {
		return errors.New("gost: this is not a relay of gost")
	}
	if h[1] != 0 {
		return refusal(h[1])
	}
	_, err := io.CopyN(io.Discard, from, int64(binary.BigEndian.Uint16(h[2:])))
	return err
}

func (r *relay) DialTCP(ctx context.Context, to uni.Target) (net.Conn, error) {
	return r.open(ctx, false, to)
}

func (r *relay) ListenUDP(ctx context.Context, first uni.Target) (uni.PacketConn, error) {
	p := &packets{r: r, q: wire.NewQueue(256), conns: map[uni.Target]net.Conn{}}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	if _, err := p.conn(ctx, first); err != nil {
		_ = p.Close()
		return nil, err
	}
	return p, nil
}

func (r *relay) Close() error {
	r.s.Close()
	return nil
}

const (
	most     = 64 // connections for the packets of one socket
	openTime = 10 * time.Second
)

type packets struct {
	r      *relay
	q      *wire.Queue
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex // also held while dialing
	conns  map[uni.Target]net.Conn
	closed bool
}

func (p *packets) conn(ctx context.Context, to uni.Target) (net.Conn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, net.ErrClosed
	}
	if c := p.conns[to]; c != nil {
		return c, nil
	}
	c, err := p.r.open(ctx, true, to)
	if err != nil {
		return nil, err
	}
	for old, x := range p.conns {
		if len(p.conns) < most {
			break
		}
		_ = x.Close()
		delete(p.conns, old)
	}
	p.conns[to] = c
	go p.read(to, c)
	return c, nil
}

func (p *packets) drop(to uni.Target, c net.Conn) {
	_ = c.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conns[to] == c {
		delete(p.conns, to)
	}
}

func (p *packets) read(from uni.Target, c net.Conn) {
	defer p.drop(from, c)
	for {
		var h [2]byte
		_, err := io.ReadFull(c, h[:])
		if err != nil {
			if no := refusal(0); errors.As(err, &no) {
				p.q.Stop(err)
			}
			return
		}
		b := make([]byte, binary.BigEndian.Uint16(h[:]))
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		p.q.Push(b, from)
	}
}

func (p *packets) WriteTo(b []byte, to uni.Target) (int, error) {
	if len(b) > 0xffff {
		return 0, errors.New("gost: the packet is too long")
	}
	ctx, cancel := context.WithTimeout(p.ctx, openTime)
	defer cancel()
	c, err := p.conn(ctx, to)
	if err != nil {
		return 0, err
	}
	out := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(b)), uint16(len(b)))
	if _, err := c.Write(append(out, b...)); err != nil {
		p.drop(to, c)
		return 0, err
	}
	return len(b), nil
}

func (p *packets) ReadFrom(b []byte) (int, uni.Target, error) { return p.q.ReadFrom(b) }
func (p *packets) SetReadDeadline(t time.Time) error          { return p.q.SetReadDeadline(t) }

func (p *packets) Close() error {
	p.cancel() // whoever dials holds the lock
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, c := range p.conns {
		_ = c.Close()
	}
	clear(p.conns)
	p.q.Stop(net.ErrClosed)
	return nil
}
