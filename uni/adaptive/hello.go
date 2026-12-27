package adaptive

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"strconv"
	"strings"

	utls "github.com/refraction-networking/utls"
)

// maxHello is the longest beginning of a connection that is looked at: a ClientHello with post-quantum keys is under 2 KB.
const maxHello = 8 << 10

// What the beginning of a connection is.
const (
	kindTLS   = "tls"
	kindHTTP  = "http"
	kindQUIC  = "quic"
	kindVoice = "voice"
)

// hello is the first thing a program says: that is what a blocking box reads.
type hello struct {
	kind       string
	host       string
	from, to   int    // where the name is
	session    []byte // TLS: the session id, a fake with the same one looks better
	incomplete bool   // the rest is in the next packets
}

// readHello looks at the beginning of a TCP connection.
func readHello(b []byte) (h hello, ok bool) {
	if len(b) >= 3 && b[0] == 0x16 && b[1] == 0x03 {
		return readTLS(b)
	}
	return readHTTP(b)
}

func readTLS(b []byte) (h hello, ok bool) {
	h.kind = kindTLS
	if len(b) < 6 {
		h.incomplete = true
		return h, true
	}
	size := 5 + int(binary.BigEndian.Uint16(b[3:]))
	if b[5] != 1 || size > maxHello { // not a ClientHello
		return h, false
	}
	if len(b) < size {
		h.incomplete = true
		return h, true
	}
	from, to, session, ok := serverName(b[5:size])
	if !ok {
		return h, true // without a name there is nothing to hide, but it is a ClientHello
	}
	h.from, h.to, h.session = from+5, to+5, session
	h.host = strings.ToLower(string(b[h.from:h.to]))
	return h, true
}

// serverName finds the name in a ClientHello without the record around it.
func serverName(b []byte) (from, to int, session []byte, ok bool) {
	if len(b) < 4+2+32+1 || b[0] != 1 {
		return
	}
	i := 4 + 2 + 32
	n := int(b[i])
	if i+1+n > len(b) {
		return
	}
	session = b[i+1 : i+1+n]
	i += 1 + n
	skip := func(width int) bool {
		if i+width > len(b) {
			return false
		}
		n := int(b[i])
		if width == 2 {
			n = n<<8 | int(b[i+1])
		}
		i += width + n
		return i <= len(b)
	}
	if !skip(2) || !skip(1) || i+2 > len(b) { // ciphers, compression
		return
	}
	for i += 2; i+4 <= len(b); {
		kind, size := binary.BigEndian.Uint16(b[i:]), int(binary.BigEndian.Uint16(b[i+2:]))
		i += 4
		if i+size > len(b) {
			return
		}
		if kind == 0 && size >= 5 && b[i+2] == 0 {
			n := int(binary.BigEndian.Uint16(b[i+3:]))
			if n == 0 || 5+n > size {
				return
			}
			return i + 5, i + 5 + n, session, true
		}
		i += size
	}
	return
}

var methods = []string{"GET ", "POST ", "HEAD ", "PUT ", "OPTIONS ", "PATCH ", "DELETE ", "CONNECT "}

func readHTTP(b []byte) (h hello, ok bool) {
	for _, m := range methods {
		if len(b) >= len(m) && string(b[:len(m)]) == m {
			ok = true
			break
		}
	}
	if !ok {
		return
	}
	h.kind = kindHTTP
	end := bytes.Index(b, []byte("\r\n\r\n"))
	h.incomplete = end < 0 && len(b) < maxHello
	at := bytes.Index(bytes.ToLower(b), []byte("\r\nhost:"))
	if at < 0 {
		return h, true
	}
	h.from = at + 7
	for h.from < len(b) && b[h.from] == ' ' {
		h.from++
	}
	n := bytes.IndexByte(b[h.from:], '\r')
	if n < 0 {
		return h, true
	}
	h.incomplete = false // the name is here, the rest does not matter
	h.to = h.from + n
	if c := bytes.LastIndexByte(b[h.from:h.to], ':'); c >= 0 && b[h.to-1] != ']' {
		h.to = h.from + c
	}
	h.host = strings.ToLower(string(b[h.from:h.to]))
	return h, true
}

// place finds a position by its description: "1", "-1" (from the end), "host", "endhost", "sld" (the beginning of the main
// part of the name: google in www.google.com), "midsld", "endsld", all with "+2" or "-1" after them.
func (h *hello) place(s string, size int) (int, bool) {
	name, shift := s, 0
	if i := strings.LastIndexAny(s, "+-"); i > 0 {
		n, err := strconv.Atoi(s[i:])
		if err != nil {
			return 0, false
		}
		name, shift = s[:i], n
	}
	at := 0
	if n, err := strconv.Atoi(name); err == nil {
		if at = n; n < 0 {
			at = size + n
		}
	} else {
		if h.to <= h.from {
			return 0, false
		}
		host := h.host
		end := strings.LastIndexByte(host, '.')
		if end < 0 {
			end = len(host)
		}
		begin := strings.LastIndexByte(host[:end], '.') + 1
		switch name {
		case "host":
			at = h.from
		case "endhost":
			at = h.to
		case "sld":
			at = h.from + begin
		case "midsld":
			at = h.from + (begin+end)/2
		case "endsld":
			at = h.from + end
		default:
			return 0, false
		}
	}
	at += shift
	return at, at > 0 && at < size
}

// ---------- UDP ----------

func readDatagram(b []byte) (h hello, ok bool) {
	switch {
	case len(b) >= 1200 && b[0]&0xc0 == 0xc0: // a client pads its first packet to 1200 bytes
		host, initial := readQUIC(b)
		return hello{kind: kindQUIC, host: host}, initial
	case len(b) >= 20 && b[0]&0xc0 == 0 && binary.BigEndian.Uint32(b[4:]) == 0x2112a442 && int(binary.BigEndian.Uint16(b[2:]))+20 == len(b): // STUN
		return hello{kind: kindVoice}, true
	case len(b) == 74 && binary.BigEndian.Uint32(b) == 0x00010046: // Discord asks for its own address
		return hello{kind: kindVoice}, true
	}
	return
}

var quicVersions = map[uint32]struct {
	salt          []byte
	key, iv, hp   string
	initial, mask byte
}{
	1: {salt: []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a},
		key: "quic key", iv: "quic iv", hp: "quic hp", initial: 0x00, mask: 0x30},
	0x6b3343cf: {salt: []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9},
		key: "quicv2 key", iv: "quicv2 iv", hp: "quicv2 hp", initial: 0x10, mask: 0x30},
}

type quicKeys struct {
	aead cipher.AEAD
	hp   cipher.Block
	iv   []byte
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

// initialKeys are known to everybody who sees the packet: they depend only on the connection id in it.
func initialKeys(version uint32, dcid []byte) (*quicKeys, bool) {
	v, ok := quicVersions[version]
	if !ok {
		return nil, false
	}
	common, err := hkdf.Extract(sha256.New, dcid, v.salt)
	if err != nil {
		return nil, false
	}
	secret := expand(common, "client in", 32)
	block, err := aes.NewCipher(expand(secret, v.key, 16))
	if err != nil {
		return nil, false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	hp, err := aes.NewCipher(expand(secret, v.hp, 16))
	if err != nil {
		return nil, false
	}
	return &quicKeys{aead, hp, expand(secret, v.iv, 12)}, true
}

func varint(b []byte) (v uint64, n int) {
	if len(b) == 0 {
		return 0, 0
	}
	n = 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v = uint64(b[0] & 0x3f)
	for _, x := range b[1:n] {
		v = v<<8 | uint64(x)
	}
	return v, n
}

// readQUIC says whether b is the first packet of a QUIC connection and finds the name in it, if the whole of it is there.
func readQUIC(b []byte) (host string, initial bool) {
	plain, initial := openQUIC(b)
	var c cryptoData
	c.add(plain)
	return c.name(), initial
}

// openQUIC decrypts the first packet of a QUIC connection.
func openQUIC(b []byte) (plain []byte, initial bool) {
	if len(b) < 7 {
		return
	}
	version := binary.BigEndian.Uint32(b[1:])
	v, ok := quicVersions[version]
	if !ok || b[0]&v.mask != v.initial {
		return
	}
	i := 6 + int(b[5])
	if i >= len(b) || b[5] > 20 {
		return
	}
	dcid := b[6:i]
	i += 1 + int(b[i])
	if i >= len(b) {
		return
	}
	token, n := varint(b[i:])
	if n == 0 || token > uint64(len(b)) {
		return
	}
	i += n + int(token)
	if i >= len(b) {
		return
	}
	size, n := varint(b[i:])
	i += n
	if n == 0 || size < 20 || uint64(i)+size > uint64(len(b)) {
		return
	}
	initial = true
	keys, ok := initialKeys(version, dcid)
	if !ok {
		return
	}
	p := bytes.Clone(b[:i+int(size)])
	var mask [16]byte
	keys.hp.Encrypt(mask[:], p[i+4:i+20])
	p[0] ^= mask[0] & 0x0f
	numberLen := int(p[0]&3) + 1
	number := uint32(0)
	for j := range numberLen {
		p[i+j] ^= mask[1+j]
		number = number<<8 | uint32(p[i+j])
	}
	nonce := bytes.Clone(keys.iv)
	for j := range 4 {
		nonce[8+j] ^= byte(number >> (24 - 8*j))
	}
	if plain, err := keys.aead.Open(nil, nonce, p[i+numberLen:], p[:i+numberLen]); err == nil {
		return plain, true
	}
	return nil, true
}

// cryptoData is a ClientHello of QUIC: it comes in pieces, those of Chrome out of order.
type cryptoData struct {
	all  [maxHello]byte
	have [maxHello]bool
	end  int
}

// add takes the pieces out of a decrypted packet.
func (c *cryptoData) add(b []byte) {
	for len(b) > 0 {
		kind := b[0]
		b = b[1:]
		switch kind {
		case 0, 1: // padding, ping
			continue
		case 6:
			at, n := varint(b)
			size, m := varint(b[n:])
			if n == 0 || m == 0 || size > uint64(len(b)-n-m) || at > maxHello || at+size > maxHello {
				return
			}
			b = b[n+m:]
			copy(c.all[at:], b[:size])
			for i := range size {
				c.have[at+i] = true
			}
			c.end = max(c.end, int(at+size))
			b = b[size:]
		default:
			return
		}
	}
}

// name is empty until the whole ClientHello is there.
func (c *cryptoData) name() string {
	for _, ok := range c.have[:c.end] {
		if !ok {
			return ""
		}
	}
	from, to, _, ok := serverName(c.all[:c.end])
	if !ok {
		return ""
	}
	return strings.ToLower(string(c.all[from:to]))
}

// ---------- fakes ----------

// fakeTLS is the ClientHello of Chrome for a site nobody blocks. session is that of the real one.
func fakeTLS(host string, session []byte) ([]byte, error) {
	u := utls.UClient(nil, &utls.Config{ServerName: host}, utls.HelloChrome_120) // the last one without the big keys: it fits into a packet
	if err := u.BuildHandshakeState(); err != nil {
		return nil, err
	}
	raw := u.HandshakeState.Hello.Raw
	if len(raw) < 4+2+32+1+32 {
		return nil, errors.New("adaptive: strange ClientHello")
	}
	b := append([]byte{0x16, 0x03, 0x01, byte(len(raw) >> 8), byte(len(raw))}, raw...)
	if len(session) == 32 && b[5+4+2+32] == 32 {
		copy(b[5+4+2+32+1:], session)
	}
	return b, nil
}

// fakeQUIC is the first packet of a QUIC connection to such a site.
func fakeQUIC(host string) ([]byte, error) {
	c := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: host, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519}}})
	defer c.Close()
	dcid, scid := make([]byte, 8), make([]byte, 8)
	for i := range dcid {
		dcid[i], scid[i] = byte(rand.Uint32()), byte(rand.Uint32())
	}
	c.SetTransportParameters(append([]byte{0x0f, 8}, scid...)) // initial_source_connection_id
	if err := c.Start(context.Background()); err != nil {
		return nil, err
	}
	var h []byte
	for {
		e := c.NextEvent()
		if e.Kind == tls.QUICNoEvent {
			break
		}
		if e.Kind == tls.QUICWriteData && e.Level == tls.QUICEncryptionLevelInitial {
			h = append(h, e.Data...)
		}
	}
	const total, numberLen = 1200, 4
	keys, _ := initialKeys(1, dcid)
	head := []byte{0xc0 | (numberLen - 1), 0, 0, 0, 1, 8}
	head = append(append(append(head, dcid...), 8), scid...)
	head = append(head, 0) // no token
	size := total - len(head) - 2
	head = append(head, 0x40|byte(size>>8), byte(size))
	number := len(head)
	head = append(head, 0, 0, 0, byte(rand.IntN(3)))
	plain := make([]byte, size-numberLen-keys.aead.Overhead())
	f := append([]byte{6, 0}, 0x40|byte(len(h)>>8), byte(len(h)))
	if len(f)+len(h) > len(plain) {
		return nil, errors.New("adaptive: the ClientHello does not fit into a packet")
	}
	copy(plain, append(f, h...))
	nonce := bytes.Clone(keys.iv)
	nonce[11] ^= head[number+3]
	b := keys.aead.Seal(head, nonce, plain, head)
	var mask [16]byte
	keys.hp.Encrypt(mask[:], b[number+4:number+20])
	b[0] ^= mask[0] & 0x0f
	for i := range numberLen {
		b[number+i] ^= mask[1+i]
	}
	return b, nil
}
