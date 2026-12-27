package adaptive

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
)

const (
	protoTCP = 6
	protoUDP = 17

	flagFIN = 0x01
	flagSYN = 0x02
	flagRST = 0x04
	flagPSH = 0x08

	optionEnd       = 0
	optionNop       = 1
	optionMD5       = 19
	optionTimestamp = 8
)

// packet is a whole IP packet with TCP or UDP inside. Anything unusual (fragments, IPv6 with extensions) is not a packet
// for us and passes untouched.
type packet struct {
	b     []byte
	v6    bool
	proto byte
	l4    int // where TCP or UDP begins
	data  int // where its payload begins
}

func parsePacket(b []byte) (p packet, ok bool) {
	if len(b) < 20 {
		return
	}
	var total int
	switch b[0] >> 4 {
	case 4:
		p.l4 = int(b[0]&0x0f) * 4
		total = int(binary.BigEndian.Uint16(b[2:]))
		if p.l4 < 20 || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 { // a fragment
			return
		}
		p.proto = b[9]
	case 6:
		if len(b) < 40 {
			return
		}
		p.v6, p.l4, p.proto = true, 40, b[6]
		total = 40 + int(binary.BigEndian.Uint16(b[4:]))
	default:
		return
	}
	if total < p.l4 || total > len(b) {
		return
	}
	b = b[:total]
	switch p.proto {
	case protoTCP:
		if len(b) < p.l4+20 {
			return
		}
		p.data = p.l4 + int(b[p.l4+12]>>4)*4
		if p.data < p.l4+20 || p.data > len(b) {
			return
		}
	case protoUDP:
		if p.data = p.l4 + 8; len(b) < p.data {
			return
		}
	default:
		return
	}
	p.b = b
	return p, true
}

func (p *packet) payload() []byte { return p.b[p.data:] }

func (p *packet) src() netip.AddrPort {
	return netip.AddrPortFrom(p.addr(12, 8), binary.BigEndian.Uint16(p.b[p.l4:]))
}

func (p *packet) dst() netip.AddrPort {
	return netip.AddrPortFrom(p.addr(16, 24), binary.BigEndian.Uint16(p.b[p.l4+2:]))
}

func (p *packet) addr(four, six int) netip.Addr {
	if p.v6 {
		return netip.AddrFrom16([16]byte(p.b[six:]))
	}
	return netip.AddrFrom4([4]byte(p.b[four:]))
}

func (p *packet) seq() uint32 { return binary.BigEndian.Uint32(p.b[p.l4+4:]) }
func (p *packet) flags() byte { return p.b[p.l4+13] }

// options calls f for every TCP option with its place in the packet.
func (p *packet) options(f func(kind byte, at, size int) bool) {
	for i := p.l4 + 20; i < p.data; {
		kind := p.b[i]
		if kind == optionEnd {
			return
		}
		size := 1
		if kind != optionNop {
			if i+1 >= p.data {
				return
			}
			if size = int(p.b[i+1]); size < 2 || i+size > p.data {
				return
			}
		}
		if !f(kind, i, size) {
			return
		}
		i += size
	}
}

func (p *packet) timestamp() (at int) {
	p.options(func(kind byte, i, size int) bool {
		if kind == optionTimestamp && size == 10 {
			at = i
			return false
		}
		return true
	})
	return
}

// Fool makes a packet that the server throws away and the box on the way takes for a real one. At least one of the ways
// has to work, or the fake would end up in the connection: see usable.
type Fool struct {
	// Time moves the TCP timestamp back: the server takes the packet for one from the past (RFC 7323, PAWS). Needs
	// timestamps in the connection, which Windows does not use by default.
	Time uint32 `json:"time,omitempty"`
	// Seq and Ack move the numbers back, out of the window of the server.
	Seq uint32 `json:"seq,omitempty"`
	Ack uint32 `json:"ack,omitempty"`
	// MD5 adds a signature nobody has asked for: Linux throws such packets away. Not enough alone.
	MD5 bool `json:"md5,omitempty"`
}

// usable says whether a fake made of p would not be taken by the server.
func (f Fool) usable(p *packet) bool {
	return f.Seq > maxHello || f.Time > 0 && p.timestamp() > 0
}

// how a copy of a packet differs from it.
type change struct {
	payload []byte
	shift   int  // of the sequence number
	last    bool // the end of what the program has sent: its flags stay
	zeroID  bool
	fool    *Fool
}

// remake builds a packet with the headers of p.
func (p *packet) remake(c change) []byte {
	head := p.b[:p.data]
	var extra []byte
	if c.fool != nil && c.fool.MD5 && p.proto == protoTCP && p.data-p.l4+20 <= 60 {
		extra = make([]byte, 20)
		extra[0], extra[1], extra[18], extra[19] = optionMD5, 18, optionNop, optionNop
		for i := 2; i < 18; i++ {
			extra[i] = byte(rand.Uint32())
		}
	}
	b := make([]byte, 0, len(head)+len(extra)+len(c.payload))
	b = append(append(append(b, head...), extra...), c.payload...)
	n := packet{b: b, v6: p.v6, proto: p.proto, l4: p.l4, data: p.data + len(extra)}
	if p.proto == protoTCP {
		t := b[p.l4:]
		t[12] = byte((n.data-n.l4)/4)<<4 | t[12]&0x0f
		seq := p.seq() + uint32(int32(c.shift))
		if !c.last {
			t[13] &^= flagFIN | flagPSH
		}
		if f := c.fool; f != nil {
			seq -= f.Seq
			binary.BigEndian.PutUint32(t[8:], binary.BigEndian.Uint32(t[8:])-f.Ack)
			if at := n.timestamp(); at > 0 && f.Time > 0 {
				binary.BigEndian.PutUint32(b[at+2:], binary.BigEndian.Uint32(b[at+2:])-f.Time)
			}
		}
		binary.BigEndian.PutUint32(t[4:], seq)
	} else {
		binary.BigEndian.PutUint16(b[p.l4+4:], uint16(len(b)-p.l4))
	}
	if p.v6 {
		binary.BigEndian.PutUint16(b[4:], uint16(len(b)-40))
	} else {
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		id := uint16(rand.Uint32())
		if c.zeroID {
			id = 0
		}
		binary.BigEndian.PutUint16(b[4:], id)
	}
	n.checksums()
	return b
}

func sum(b []byte, s uint32) uint32 {
	for len(b) >= 2 {
		s += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) > 0 {
		s += uint32(b[0]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return s
}

func (p *packet) l4sum() uint32 {
	s := uint32(p.proto) + uint32(len(p.b)-p.l4)
	if p.v6 {
		s = sum(p.b[8:40], s)
	} else {
		s = sum(p.b[12:20], s)
	}
	return sum(p.b[p.l4:], s)
}

func (p *packet) checksums() {
	if !p.v6 {
		p.b[10], p.b[11] = 0, 0
		binary.BigEndian.PutUint16(p.b[10:], ^uint16(sum(p.b[:p.l4], 0)))
	}
	at := p.l4 + 16
	if p.proto == protoUDP {
		at = p.l4 + 6
	}
	p.b[at], p.b[at+1] = 0, 0
	c := ^uint16(p.l4sum())
	if c == 0 && p.proto == protoUDP {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(p.b[at:], c)
}
