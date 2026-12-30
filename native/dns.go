package native

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/parewes/uniconnect-core/v2/uni/route"
)

const (
	questionTimeout = 12 * time.Second
	streamPatience  = 15 * time.Second // between two questions in one connection
	smallAnswer     = 512              // for those who do not say that they take more
	mostStreams     = 64
)

// ---------- questions of the clients ----------

// reply answers the question in p; nil: it is not a question. most is how long the answer may be, 0: as the question says.
func (c *Core) reply(p []byte, inbound string, from netip.AddrPort, most int) []byte {
	q := &mdns.Msg{}
	if q.Unpack(p) != nil || q.Response || len(q.Question) == 0 {
		return nil
	}
	if most == 0 {
		most = smallAnswer
		if o := q.IsEdns0(); o != nil {
			most = max(most, int(o.UDPSize()))
		}
	}
	r := c.exchange(q, inbound, from)
	r.Compress = true
	r.Truncate(most)
	out, err := r.Pack()
	if err != nil {
		c.log.debug("dns: ", err)
		return nil
	}
	return out
}

func (c *Core) exchange(q *mdns.Msg, inbound string, from netip.AddrPort) *mdns.Msg {
	ctx, cancel := context.WithTimeout(c.ctx, questionTimeout)
	defer cancel()
	s := c.state.Load()
	name := q.Question[0].Name
	x := &asked{Conn: route.Conn{Domain: route.Host(name), Inbound: inbound}, from: from}
	if from.IsValid() {
		x.owner = func() (string, uint32) { return c.programOf("udp", from, netip.AddrPort{}) }
	}
	r, by, err := s.policy.answer(ctx, s, q, x)
	c.log.debug("dns ", strings.TrimSuffix(name, "."), " ", mdns.TypeToString[q.Question[0].Qtype], ": ", by)
	if err != nil {
		if c.ctx.Err() == nil {
			c.log.often("dns "+by, "dns ", strings.TrimSuffix(name, "."), ": ", err)
		}
		return (&mdns.Msg{}).SetRcode(q, mdns.RcodeServerFailure)
	}
	if s.seen != nil {
		s.seen.put(q, r, time.Now())
	}
	r.Id = q.Id
	return r
}

// isQuestion looks only at the head: that is enough to tell DNS from a game that uses its port.
func isQuestion(p []byte) bool {
	return len(p) >= 12+5 && p[2]&0xf8 == 0 && binary.BigEndian.Uint16(p[4:]) == 1 && binary.BigEndian.Uint16(p[6:]) == 0
}

// ask answers a packet in the background. There is a limit: a flood of questions must not take all of the memory.
func (c *Core) ask(p []byte, inbound string, from netip.AddrPort, send func([]byte)) {
	select {
	case c.asked <- struct{}{}:
	default:
		c.log.often("questions", "too many questions to DNS at once, some are not answered")
		return
	}
	go func() {
		defer func() { <-c.asked }()
		if out := c.reply(p, inbound, from, 0); out != nil {
			send(out)
		}
	}()
}

// serveStream answers the questions in a TCP connection until it ends.
func (c *Core) serveStream(conn net.Conn, inbound string, from netip.AddrPort) {
	stop := context.AfterFunc(c.ctx, func() { _ = conn.Close() })
	defer stop()
	for {
		_ = conn.SetReadDeadline(time.Now().Add(streamPatience))
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		p := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, p); err != nil {
			return
		}
		out := c.reply(p, inbound, from, mdns.MaxMsgSize)
		if out == nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(streamPatience))
		if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)); err != nil {
			return
		}
	}
}

// dnsServer listens on an address of the router: its own DNS server sends the questions here.
type dnsServer struct {
	packets net.PacketConn
	streams net.Listener
}

func (c *Core) listenDNS(o dnsOptions) (*dnsServer, error) {
	d := &dnsServer{}
	var err error
	if d.packets, err = net.ListenPacket("udp", o.at.String()); err != nil {
		return nil, err
	}
	if d.streams, err = net.Listen("tcp", o.at.String()); err != nil {
		_ = d.packets.Close()
		return nil, err
	}
	c.wg.Go(func() {
		b := make([]byte, 4096)
		for {
			n, from, err := d.packets.ReadFrom(b)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				continue // about a packet that somebody did not want
			}
			c.ask(append([]byte(nil), b[:n]...), o.Tag, netip.AddrPort{}, func(out []byte) { _, _ = d.packets.WriteTo(out, from) })
		}
	})
	c.wg.Go(func() {
		room := make(chan struct{}, mostStreams)
		for {
			conn, err := d.streams.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				if !pause(c.ctx, time.Second) {
					return
				}
				continue
			}
			select {
			case room <- struct{}{}:
			default:
				_ = conn.Close()
				continue
			}
			go func() {
				defer func() { <-room }()
				defer conn.Close()
				c.serveStream(conn, o.Tag, netip.AddrPort{})
			}()
		}
	})
	return d, nil
}

func (d *dnsServer) close() {
	_ = d.packets.Close()
	_ = d.streams.Close()
}

// ---------- the resolver of the system ----------

const (
	systemTimeout = 4 * time.Second // for one server
	lookEvery     = 5 * time.Second
)

// systemDNS asks the servers that the system has got from its network. It never goes through our own tunnel: there it would
// ask us.
type systemDNS struct {
	out *egress

	mu      sync.Mutex
	looked  time.Time
	servers []netip.AddrPort
}

func (s *systemDNS) list() []netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.servers == nil || time.Since(s.looked) > lookEvery {
		if now := systemServers(); len(now) > 0 {
			s.servers = now
		}
		s.looked = time.Now()
	}
	return s.servers
}

func (s *systemDNS) exchange(ctx context.Context, q *mdns.Msg) (*mdns.Msg, error) {
	list := s.list()
	if len(list) == 0 {
		return nil, errors.New("the system has no DNS server")
	}
	var errs []error
	for _, server := range list {
		d := s.out.netDialer(server.Addr())
		d.Timeout = systemTimeout
		r, _, err := (&mdns.Client{Timeout: systemTimeout, UDPSize: 4096, Dialer: d}).ExchangeContext(ctx, q, server.String())
		if err == nil && r.Truncated {
			if full, _, err := (&mdns.Client{Net: "tcp", Timeout: systemTimeout, Dialer: d}).ExchangeContext(ctx, q, server.String()); err == nil {
				r = full
			}
		}
		if err == nil {
			return r, nil
		}
		if errs = append(errs, err); ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

func (s *systemDNS) lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	if strings.EqualFold(name, "localhost") {
		return []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1})}, nil
	}
	return both(func(typ uint16) (*mdns.Msg, error) { return s.exchange(ctx, question(name, typ)) })
}
