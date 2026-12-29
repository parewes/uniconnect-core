package ipsec

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/ipnet"
)

// What IKEv2 and L2TP have in common: a socket that carries both the talk about keys and the packets, and the life of a
// tunnel.

const (
	portIKE  = 500
	portNAT  = 4500
	natEvery = 20 * time.Second // so that a router on the way does not forget us
)

type wire struct {
	pc     uni.PacketConn
	server uni.Target
	talk   chan []byte // messages about keys, without the marker

	mu       sync.Mutex
	children map[uint32]*child // by the number that we have given
	current  atomic.Pointer[child]
	inside   func(next byte, p []byte) // what has come out of a packet; not kept

	heard, said atomic.Int64
	done        chan struct{}
	once        sync.Once
	err         error
	last        func() // says goodbye
}

func openWire(ctx context.Context, via uni.Dialer, server uni.Target) (*wire, error) {
	pc, err := via.ListenUDP(ctx, server)
	if err != nil {
		return nil, err
	}
	w := &wire{pc: pc, server: server, talk: make(chan []byte, 32), children: map[uint32]*child{}, done: make(chan struct{})}
	go w.receive()
	return w, nil
}

func (w *wire) to(port uint16) uni.Target {
	t := w.server
	t.Port = port
	return t
}

func (w *wire) receive() {
	b := make([]byte, 64<<10)
	for {
		n, _, err := w.pc.ReadFrom(b)
		if err != nil {
			select {
			case <-w.done:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				w.end(err)
				return
			}
			time.Sleep(10 * time.Millisecond) // about a packet that has not arrived
			continue
		}
		p := b[:n]
		if len(p) < 8 { // a byte that keeps the way open
			continue
		}
		spi := binary.BigEndian.Uint32(p)
		if spi != 0 {
			w.mu.Lock()
			c := w.children[spi]
			w.mu.Unlock()
			if c != nil {
				if next, body, ok := c.open(p); ok {
					w.heard.Store(time.Now().UnixNano())
					w.inside(next, body)
				}
				continue
			}
			// on the port 500 a message begins with our own number: there is no marker
		} else {
			p = p[4:]
		}
		if len(p) < 28 {
			continue
		}
		select {
		case w.talk <- append([]byte{}, p...):
		default: // it will come again
		}
	}
}

// tell sends a message about keys to the port 4500, where a marker says that it is no packet.
func (w *wire) tell(p []byte) error {
	_, err := w.pc.WriteTo(append(make([]byte, 4, 4+len(p)), p...), w.to(portNAT))
	return err
}

func (w *wire) tellPlain(p []byte) error {
	_, err := w.pc.WriteTo(p, w.to(portIKE))
	return err
}

func (w *wire) send(next byte, p []byte) error {
	c := w.current.Load()
	if c == nil {
		return errors.New("there is no key yet")
	}
	out, err := c.seal(next, p)
	if err != nil {
		w.end(err)
		return err
	}
	w.said.Store(time.Now().UnixNano())
	_, err = w.pc.WriteTo(out, w.to(portNAT))
	return err
}

// use begins to send with the new keys; those before still open packets for a while.
func (w *wire) use(c *child) {
	w.mu.Lock()
	w.children[c.spiIn] = c
	w.mu.Unlock()
	if old := w.current.Swap(c); old != nil {
		time.AfterFunc(time.Minute, func() { w.drop(old.spiIn) })
	}
	w.heard.Store(time.Now().UnixNano())
}

func (w *wire) drop(spiIn uint32) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.children, spiIn)
}

func (w *wire) end(err error) {
	w.once.Do(func() {
		if w.last != nil {
			w.last()
		}
		w.err = err
		close(w.done)
		_ = w.pc.Close()
	})
}

func (w *wire) Done() <-chan struct{} { return w.done }
func (w *wire) Err() error {
	select {
	case <-w.done:
		return w.err
	default:
		return nil
	}
}
func (w *wire) Close() error { w.end(net.ErrClosed); return nil }

var errSilent = errors.New("the server does not answer")

// ask sends a message until take likes an answer. take gives an error to end it, and true when it has got what it wants.
func (w *wire) ask(ctx context.Context, send func() error, take func(p []byte) (bool, error)) error {
	pause := time.Second
	begun := time.Now()
	for {
		if err := send(); err != nil && errors.Is(err, net.ErrClosed) {
			return err
		}
		again := time.NewTimer(pause)
	wait:
		for {
			select {
			case <-ctx.Done():
				again.Stop()
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return errSilent
				}
				return context.Cause(ctx)
			case <-w.done:
				again.Stop()
				return w.err
			case p := <-w.talk:
				ok, err := take(p)
				if ok || err != nil {
					again.Stop()
					return err
				}
			case <-again.C:
				break wait
			}
		}
		if pause *= 2; time.Since(begun) > 30*time.Second {
			return errSilent
		}
	}
}

func refused(format string, a ...any) error { return &ipnet.Refused{Err: fmt.Errorf(format, a...)} }

// ---------- payloads: the same frame in both versions ----------

type payload struct {
	kind byte
	body []byte
}

func appendPayloads(b []byte, list []payload) []byte {
	for i, p := range list {
		next := byte(0)
		if i+1 < len(list) {
			next = list[i+1].kind
		}
		b = append(b, next, 0)
		b = append(binary.BigEndian.AppendUint16(b, uint16(4+len(p.body))), p.body...)
	}
	return b
}

func readPayloads(kind byte, b []byte) (list []payload, err error) {
	for kind != 0 {
		if len(b) < 4 {
			return nil, errors.New("a message is cut off")
		}
		n := int(binary.BigEndian.Uint16(b[2:]))
		if n < 4 || n > len(b) {
			return nil, errors.New("a message is damaged")
		}
		list = append(list, payload{kind, b[4:n]})
		kind, b = b[0], b[n:]
	}
	return list, nil
}

func find(list []payload, kind byte) []byte {
	for _, p := range list {
		if p.kind == kind {
			return p.body
		}
	}
	return nil
}

func first(list []payload) byte {
	if len(list) == 0 {
		return 0
	}
	return list[0].kind
}
