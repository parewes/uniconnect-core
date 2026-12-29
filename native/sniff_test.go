package native

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

// hello is what a program sends first.
func hello(t *testing.T, start func(net.Conn)) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go start(a)
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	var h [5]byte
	if _, err := io.ReadFull(b, h[:]); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, binary.BigEndian.Uint16(h[3:]))
	if _, err := io.ReadFull(b, body); err != nil {
		t.Fatal(err)
	}
	return append(h[:], body...)
}

func TestSniffStream(t *testing.T) {
	golang := hello(t, func(c net.Conn) { _ = tls.Client(c, &tls.Config{ServerName: "Go.Example"}).Handshake() })
	chrome := hello(t, func(c net.Conn) {
		_ = utls.UClient(c, &utls.Config{ServerName: "chrome.example"}, utls.HelloChrome_Auto).Handshake()
	})
	nameless := hello(t, func(c net.Conn) { _ = tls.Client(c, &tls.Config{InsecureSkipVerify: true}).Handshake() })
	// the same in records of a hundred bytes
	var cut []byte
	for rest := chrome[5:]; len(rest) > 0; {
		n := min(100, len(rest))
		cut = append(append(cut, 0x16, 3, 1, 0, byte(n)), rest[:n]...)
		rest = rest[n:]
	}
	for _, c := range []struct {
		name             string
		b                []byte
		protocol, domain string
	}{
		{"go", golang, "tls", "go.example"}, {"chrome", chrome, "tls", "chrome.example"}, {"records", cut, "tls", "chrome.example"},
		{"no name", nameless, "tls", ""},
		{"http", []byte("GET / HTTP/1.1\r\nUser-Agent: x\r\nhost: Site.Example:8080\r\n\r\n"), "http", "site.example"},
		{"http, address", []byte("GET / HTTP/1.1\r\nHost: 192.0.2.1:80\r\n\r\n"), "http", ""},
		{"http, IPv6", []byte("GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n"), "http", ""},
		{"http, nonsense", []byte("GET / HTTP/1.1\r\nHost: a\tb\x1b[0m\r\n\r\n"), "http", ""},
		{"torrent", []byte("\x13BitTorrent protocol........"), "bittorrent", ""},
		{"ssh", []byte("SSH-2.0-OpenSSH\r\n"), "ssh", ""},
		{"nothing known", []byte("hello, world"), "", ""},
	} {
		protocol, domain, more := streamProtocol(c.b)
		if protocol != c.protocol || domain != c.domain || more {
			t.Errorf("%s: %q %q %v", c.name, protocol, domain, more)
		}
		for i := range c.b { // in pieces: the answer is never wrong, at most it is "more"
			if _, domain, more := streamProtocol(c.b[:i]); !more && domain != c.domain {
				t.Errorf("%s: %d bytes: %q", c.name, i, domain)
				break
			}
		}
	}

	// by pieces from a connection; what was read is not lost
	a, b := net.Pipe()
	go func() {
		for _, x := range chrome {
			_, _ = a.Write([]byte{x})
		}
	}()
	first, _, domain := peek(b, nil, nil)
	if domain != "chrome.example" || !bytes.Equal(first, chrome) {
		t.Fatalf("%q, %d bytes of %d", domain, len(first), len(chrome))
	}
	start := time.Now()
	if first, _, _ := peek(b, nil, nil); len(first) != 0 || time.Since(start) > 2*time.Second {
		t.Fatal("a silent program")
	}
}

// initial makes a first packet of QUIC with a piece of a ClientHello in it.
func initial(hello []byte, at int, number byte) []byte {
	id := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	v := quicVersions[1]
	common, _ := hkdf.Extract(sha256.New, id, v.salt)
	secret := expand(common, "client in", 32)
	block, _ := aes.NewCipher(expand(secret, v.key, 16))
	hide, _ := aes.NewCipher(expand(secret, v.hp, 16))
	aead, _ := cipher.NewGCM(block)
	head := append(append([]byte{0xc0, 0, 0, 0, 1, 8}, id...), 0, 0)
	size := 1200 - len(head) - 2
	head = append(head, 0x40|byte(size>>8), byte(size), number)
	plain := []byte{1, 6} // a ping, then a piece
	plain = binary.BigEndian.AppendUint16(plain, 0x4000|uint16(at))
	plain = binary.BigEndian.AppendUint16(plain, 0x4000|uint16(len(hello)))
	plain = append(plain, hello...)
	plain = append(plain, make([]byte, size-1-16-len(plain))...)
	nonce := expand(secret, v.iv, 12)
	nonce[11] ^= number
	p := aead.Seal(bytes.Clone(head), nonce, plain, head)
	var mask [16]byte
	n := len(head) - 1
	hide.Encrypt(mask[:], p[n+4:n+20])
	p[0] ^= mask[0] & 0x0f
	p[n] ^= mask[1]
	return p
}

func TestSniffQUIC(t *testing.T) {
	c := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: "quic.example", NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}})
	defer c.Close()
	c.SetTransportParameters([]byte{})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	var h []byte
	for e := c.NextEvent(); e.Kind != tls.QUICNoEvent; e = c.NextEvent() {
		if e.Kind == tls.QUICWriteData {
			h = append(h, e.Data...)
		}
	}
	half := len(h) / 2
	one, two := initial(h[half:], half, 1), initial(h[:half], 0, 0) // out of order, as Chrome does
	if packetProtocol(one) != "quic" || packetProtocol(two) != "quic" {
		t.Fatal("it is not taken for QUIC")
	}
	var q quicHello
	q.add(one)
	if q.name() != "" {
		t.Fatal("a name out of half of a hello")
	}
	q.add(two)
	if q.name() != "quic.example" {
		t.Fatalf("%q", q.name())
	}
	two[600] ^= 1
	if packetProtocol(two) == "quic" {
		t.Fatal("a damaged packet")
	}
	stun := append([]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}, make([]byte, 12)...)
	if packetProtocol(stun) != "stun" || packetProtocol(make([]byte, 1300)) != "" || packetProtocol(nil) != "" {
		t.Fatal("other packets")
	}
}

func FuzzSniff(f *testing.F) {
	f.Add([]byte("\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: x"))
	f.Add(initial([]byte("x"), 0, 0))
	f.Fuzz(func(_ *testing.T, b []byte) {
		streamProtocol(b)
		packetProtocol(b)
		var q quicHello
		q.add(b)
		q.name()
		isQuestion(b)
		isPing(b)
		serverName(b)
	})
}
