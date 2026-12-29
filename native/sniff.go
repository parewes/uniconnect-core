package native

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Rules name sites, packets have only addresses. The name is in the first bytes that a program sends: in the ClientHello of
// TLS, in the head of an HTTP request, in the first packets of QUIC. Nothing is changed in them.

const (
	mostHello     = 16 << 10
	streamHello   = 300 * time.Millisecond // so long the program may think before it says something
	mostQUICHello = 8 << 10
)

// speaksFirst: on these ports the server begins, waiting for the program would only take time.
func speaksFirst(port uint16) bool {
	return slices.Contains([]uint16{21, 22, 23, 25, 110, 119, 143, 194, 587, 993, 995, 3306, 5900, 6667}, port)
}

// peek reads the first bytes of a connection until it is clear what they are. b is what has been read already. kinds are the
// protocols that somebody wants to know about: as soon as it is none of them, nobody waits any more; nil: all.
func peek(c interface {
	Read([]byte) (int, error)
	SetReadDeadline(time.Time) error
}, b []byte, kinds []string) (first []byte, protocol, domain string) {
	_ = c.SetReadDeadline(time.Now().Add(streamHello))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	wanted := func(kind string) bool { return kinds == nil || slices.Contains(kinds, kind) }
	unclear := func() bool { // the bytes may still become something that is wanted
		return len(b) == 0 || b[0] == 0x16 && wanted("tls") || b[0] != 0x16 && (wanted("http") || wanted("bittorrent") && b[0] == 19 || wanted("ssh") && b[0] == 'S')
	}
	if len(b) > 0 {
		var more bool
		if protocol, domain, more = streamProtocol(b); !more || !unclear() {
			return b, protocol, domain
		}
	}
	if cap(b) == 0 {
		b = make([]byte, 0, 2<<10)
	}
	for {
		if len(b) == cap(b) {
			if len(b) >= mostHello {
				return b, protocol, domain
			}
			b = slices.Grow(b, len(b))
		}
		n, err := c.Read(b[len(b):cap(b)])
		b = b[:len(b)+n]
		var more bool
		if protocol, domain, more = streamProtocol(b); !more || err != nil || !unclear() {
			return b, protocol, domain
		}
	}
}

// streamProtocol: more means that the next bytes may tell more.
func streamProtocol(b []byte) (protocol, domain string, more bool) {
	switch {
	case len(b) == 0:
		return "", "", true
	case b[0] == 0x16:
		return tlsHello(b)
	case b[0] == 19:
		const torrent = "\x13BitTorrent protocol"
		if n := min(len(b), len(torrent)); string(b[:n]) == torrent[:n] {
			if n < len(torrent) {
				return "", "", true
			}
			return "bittorrent", "", false
		}
	case b[0] == 'S':
		if bytes.HasPrefix(b, []byte("SSH-")) {
			return "ssh", "", false
		}
	}
	return httpRequest(b)
}

// siteName checks what somebody calls a name of a site: it goes into rules and into the log.
func siteName(b []byte) string {
	s := strings.ToLower(strings.TrimSuffix(string(b), "."))
	if s == "" || len(s) > 253 {
		return ""
	}
	for i := range len(s) {
		if c := s[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return ""
		}
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	return s
}

// ---------- TLS ----------

// tlsHello puts the ClientHello together: it may be spread over several records.
func tlsHello(b []byte) (protocol, domain string, more bool) {
	var hello []byte
	for {
		if len(b) < 5 {
			return "tls", "", true
		}
		size := int(binary.BigEndian.Uint16(b[3:]))
		if b[0] != 0x16 || b[1] != 3 || size == 0 || size > mostHello {
			return "", "", false
		}
		whole := len(b) >= 5+size
		part := b[5:min(len(b), 5+size)]
		if hello == nil && len(part) > 0 && part[0] != 1 {
			return "", "", false
		}
		hello = append(hello, part...)
		if len(hello) >= 4 {
			if need := 4 + int(hello[1])<<16 + int(hello[2])<<8 + int(hello[3]); need > mostHello {
				return "tls", "", false
			} else if len(hello) >= need {
				return "tls", serverName(hello[:need]), false
			}
		}
		if !whole {
			return "tls", "", true
		}
		b = b[5+size:]
	}
}

// fields walks through a message; after a mistake it gives nothing.
type fields struct {
	b   []byte
	bad bool
}

func (f *fields) take(n int) []byte {
	if f.bad || n < 0 || n > len(f.b) {
		f.bad = true
		return nil
	}
	out := f.b[:n]
	f.b = f.b[n:]
	return out
}

func (f *fields) number(size int) (n int) {
	for _, x := range f.take(size) {
		n = n<<8 | int(x)
	}
	return
}

// vector is a field with its length, of so many bytes, in front of it.
func (f *fields) vector(size int) []byte { return f.take(f.number(size)) }

// serverName finds the name (SNI) in a ClientHello.
func serverName(hello []byte) string {
	f := &fields{b: hello}
	f.take(4 + 2 + 32) // kind and length, version, random
	f.vector(1)        // session
	f.vector(2)        // ciphers
	f.vector(1)        // compression
	all := &fields{b: f.vector(2)}
	for !all.bad && len(all.b) > 0 {
		kind := all.number(2)
		body := all.vector(2)
		if kind != 0 || all.bad {
			continue
		}
		names := &fields{b: body}
		names = &fields{b: names.vector(2)}
		if names.number(1) == 0 {
			return siteName(names.vector(2))
		}
		return ""
	}
	return ""
}

// ---------- HTTP ----------

var methods = []string{"GET ", "POST ", "HEAD ", "PUT ", "OPTIONS ", "PATCH ", "DELETE ", "CONNECT ", "PROPFIND "}

func httpRequest(b []byte) (protocol, domain string, more bool) {
	is := func(m string) bool { n := min(len(b), len(m)); return string(b[:n]) == m[:n] }
	i := slices.IndexFunc(methods, is)
	if i < 0 {
		return "", "", false
	}
	if len(b) < len(methods[i]) {
		return "", "", true
	}
	lines := b
	for {
		n := bytes.IndexByte(lines, '\n')
		if n < 0 {
			return "http", "", true
		}
		line := bytes.TrimRight(lines[:n], "\r")
		lines = lines[n+1:]
		if len(line) == 0 { // the head has ended
			return "http", "", false
		}
		if len(line) > 5 && strings.EqualFold(string(line[:5]), "host:") {
			host := bytes.TrimSpace(line[5:])
			if n := bytes.LastIndexByte(host, ':'); n >= 0 && !bytes.HasSuffix(host, []byte("]")) {
				host = host[:n]
			}
			return "http", siteName(host), false
		}
	}
}

// ---------- packets ----------

func packetProtocol(b []byte) string {
	switch {
	case len(b) >= 1200 && b[0]&0xc0 == 0xc0 && openInitial(b) != nil: // a client makes its first packets at least this long
		return "quic"
	case len(b) >= 20 && b[0]&0xc0 == 0 && binary.BigEndian.Uint32(b[4:]) == 0x2112a442:
		return "stun"
	case len(b) >= 13 && b[0] == 22 && b[1] == 0xfe && (b[2] == 0xff || b[2] == 0xfd):
		return "dtls"
	case isTorrent(b):
		return "bittorrent"
	}
	return ""
}

func isTorrent(b []byte) bool {
	switch {
	case len(b) >= 16 && binary.BigEndian.Uint64(b) == 0x41727101980 && binary.BigEndian.Uint32(b[8:]) == 0: // a tracker
		return true
	case bytes.HasPrefix(b, []byte("d1:ad2:id20:")), bytes.HasPrefix(b, []byte("d1:rd2:id20:")): // the table of peers
		return true
	case len(b) == 20 && b[0] == 0x41 && b[1] == 0: // uTP: the first packet of a connection
		return true
	}
	return false
}

// The keys of the first packets of QUIC come from the packets themselves (RFC 9001 and 9369): everybody can read them.
type quicVersion struct {
	salt          []byte
	key, iv, hp   string
	initial, mask byte
}

var quicVersions = map[uint32]quicVersion{
	1: {[]byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a},
		"quic key", "quic iv", "quic hp", 0x00, 0x30},
	0x6b3343cf: {[]byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9},
		"quicv2 key", "quicv2 iv", "quicv2 hp", 0x10, 0x30},
}

func expand(secret []byte, label string, size int) []byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(size))
	info = append(append(info, byte(6+len(label))), "tls13 "+label...)
	out, err := hkdf.Expand(sha256.New, secret, string(append(info, 0)), size)
	if err != nil {
		panic(err) // the sizes are ours
	}
	return out
}

// varint reads a number of QUIC.
func (f *fields) varint() int {
	if f.bad || len(f.b) == 0 {
		f.bad = true
		return 0
	}
	size := 1 << (f.b[0] >> 6)
	b := f.take(size)
	if b == nil {
		return 0
	}
	n := uint64(b[0] & 0x3f)
	for _, x := range b[1:] {
		n = n<<8 | uint64(x)
	}
	if n > 1<<30 {
		f.bad = true
		return 0
	}
	return int(n)
}

// openInitial decrypts a first packet of a client; nil: it is something else.
func openInitial(packet []byte) []byte {
	f := &fields{b: packet}
	head := f.take(5)
	if head == nil {
		return nil
	}
	v, ok := quicVersions[binary.BigEndian.Uint32(head[1:])]
	if !ok || head[0]&v.mask != v.initial {
		return nil
	}
	id := f.vector(1)            // of the server
	f.vector(1)                  // of the client
	f.take(f.varint())           // token
	size := f.varint()           // of the rest: the number of the packet and the data
	at := len(packet) - len(f.b) // where the number is
	if f.bad || size < 20 || size > len(f.b) || len(id) > 20 {
		return nil
	}
	common, err := hkdf.Extract(sha256.New, id, v.salt)
	if err != nil {
		return nil
	}
	secret := expand(common, "client in", 32)
	block, err1 := aes.NewCipher(expand(secret, v.key, 16))
	hide, err2 := aes.NewCipher(expand(secret, v.hp, 16))
	if err1 != nil || err2 != nil {
		return nil
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil
	}
	p := bytes.Clone(packet[:at+size])
	var mask [16]byte
	hide.Encrypt(mask[:], p[at+4:at+20])
	p[0] ^= mask[0] & 0x0f
	width := int(p[0]&3) + 1
	nonce := expand(secret, v.iv, 12)
	for i := range width {
		p[at+i] ^= mask[1+i]
		nonce[12-width+i] ^= p[at+i]
	}
	out, err := aead.Open(nil, nonce, p[at+width:], p[:at+width])
	if err != nil {
		return nil
	}
	return out
}

// quicHello is a ClientHello that comes in pieces, those of Chrome out of order and in several packets.
type quicHello struct {
	b    []byte
	have []bool
}

func (q *quicHello) add(packet []byte) {
	f := &fields{b: openInitial(packet)}
	for !f.bad && len(f.b) > 0 {
		switch f.number(1) {
		case 0, 1: // padding, ping
		case 6: // a piece
			at := f.varint()
			part := f.take(f.varint())
			if f.bad || at+len(part) > mostQUICHello {
				return
			}
			if end := at + len(part); end > len(q.b) {
				q.b = append(q.b, make([]byte, end-len(q.b))...)
				q.have = append(q.have, make([]bool, end-len(q.have))...)
			}
			copy(q.b[at:], part)
			for i := range part {
				q.have[at+i] = true
			}
		default:
			return
		}
	}
}

// name is empty until the whole ClientHello is there.
func (q *quicHello) name() string {
	if len(q.b) < 4 || q.b[0] != 1 {
		return ""
	}
	need := 4 + int(q.b[1])<<16 + int(q.b[2])<<8 + int(q.b[3])
	if need > len(q.b) || slices.Contains(q.have[:need], false) {
		return ""
	}
	return serverName(q.b[:need])
}
