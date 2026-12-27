package quicx

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

const (
	DefaultHop = 30 * time.Second
	MinHop     = 5 * time.Second
)

// Ports is a list of port ranges.
type Ports [][2]uint16

// ParsePorts understands "20000-30000", "20000:30000" and lists with commas.
func ParsePorts(list []string) (Ports, error) {
	var out Ports
	for _, item := range list {
		for _, s := range strings.Split(item, ",") {
			if s = strings.TrimSpace(s); s == "" {
				continue
			}
			from, to, ok := strings.Cut(strings.Replace(s, ":", "-", 1), "-")
			if !ok {
				to = from
			}
			if to == "" { // "20000:" is everything above
				to = "65535"
			}
			a, err1 := strconv.ParseUint(from, 10, 16)
			b, err2 := strconv.ParseUint(to, 10, 16)
			if err := errors.Join(err1, err2); err != nil || a == 0 || a > b {
				return nil, fmt.Errorf("bad ports %q", s)
			}
			out = append(out, [2]uint16{uint16(a), uint16(b)})
		}
	}
	return out, nil
}

func (p Ports) pick() uint16 {
	total := 0
	for _, r := range p {
		total += int(r[1]) - int(r[0]) + 1
	}
	n := rand.IntN(total)
	for _, r := range p {
		if size := int(r[1]) - int(r[0]) + 1; n < size {
			return r[0] + uint16(n)
		} else {
			n -= size
		}
	}
	return p[0][0]
}

// hopper changes the port of the server, and its own, from time to time: providers slow down long UDP flows. The server
// listens on all of these ports. The previous socket lives until the next change, packets may still be on the way to it.
type hopper struct {
	*wire.Queue
	via      uni.Dialer
	server   uni.Target
	ports    Ports
	min, max time.Duration

	mu        sync.Mutex
	cur, prev uni.PacketConn
	to        uni.Target
}

// NewHopper is a packet socket to the server that changes ports after low to high.
func NewHopper(ctx context.Context, via uni.Dialer, server uni.Target, p Ports, low, high time.Duration) (uni.PacketConn, error) {
	h := &hopper{Queue: wire.NewQueue(1024), via: via, server: server, ports: p, min: low, max: high}
	if err := h.hop(ctx); err != nil {
		return nil, err
	}
	go h.run()
	return h, nil
}

func (h *hopper) run() {
	for {
		t := time.NewTimer(h.min + rand.N(h.max-h.min+1))
		select {
		case <-h.Done():
			t.Stop()
			return
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(context.Background(), MinHop)
		_ = h.hop(ctx) // no socket now: stay on the old port, try the next time
		cancel()
	}
}

func (h *hopper) hop(ctx context.Context) error {
	to := h.server
	to.Port = h.ports.pick()
	pc, err := h.via.ListenUDP(ctx, to)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	select {
	case <-h.Done():
		return pc.Close()
	default:
	}
	if h.prev != nil {
		_ = h.prev.Close()
	}
	h.prev, h.cur, h.to = h.cur, pc, to
	go h.receive(pc)
	return nil
}

func (h *hopper) receive(pc uni.PacketConn) {
	b := make([]byte, 2048)
	for {
		n, from, err := pc.ReadFrom(b)
		if err != nil {
			h.mu.Lock()
			last := h.cur == pc
			h.mu.Unlock()
			if last {
				h.Stop(err) // the QUIC connection ends and a new one is dialed
			}
			return
		}
		h.Push(b[:n], from)
	}
}

func (h *hopper) WriteTo(p []byte, _ uni.Target) (int, error) {
	h.mu.Lock()
	pc, to := h.cur, h.to
	h.mu.Unlock()
	return pc.WriteTo(p, to)
}

func (h *hopper) Close() error {
	h.Stop(net.ErrClosed)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.prev != nil {
		_ = h.prev.Close()
	}
	return h.cur.Close()
}
