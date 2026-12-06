package unblock

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

const blockedSNI = "blocked.example.com"

// tlsEcho is a real TLS server that echoes everything back.
func tlsEcho(t *testing.T) net.Listener {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: blockedSNI}, DNSNames: []string{blockedSNI},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln
}

// dpi emulates a censor in front of the server.
//
//	segment: looks only at the first TCP segment (one Read) and resets if it carries the blocked SNI;
//	record:  reassembles the first TLS record and resets if the record carries the blocked SNI.
func dpi(t *testing.T, mode string, backend string) (addr string, blocked *int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	n := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 64<<10)
				k, err := c.Read(buf)
				if err != nil {
					return
				}
				first := buf[:k]
				for mode == "record" && len(first) < 5 { // a reassembling censor waits for the record header
					m, err := c.Read(buf[len(first):])
					if err != nil {
						return
					}
					first = buf[:len(first)+m]
				}
				if mode == "record" && first[0] == 0x16 {
					need := 5 + int(binary.BigEndian.Uint16(first[3:5]))
					for len(first) < need {
						m, err := c.Read(buf[len(first):])
						if err != nil {
							return
						}
						first = buf[:len(first)+m]
					}
					if bytes.Contains(first[5:need], []byte(blockedSNI)) {
						mu.Lock()
						n++
						mu.Unlock()
						return
					}
				} else if bytes.Contains(first, []byte(blockedSNI)) {
					mu.Lock()
					n++
					mu.Unlock()
					return
				}
				s, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer s.Close()
				if _, err := s.Write(first); err != nil {
					return
				}
				go func() { _, _ = io.Copy(c, s); c.Close() }()
				_, _ = io.Copy(s, c)
			}()
		}
	}()
	return ln.Addr().String(), &n
}

// handshake dials through the censor with an optional plan and checks the echo of a large payload.
func handshake(addr string, p *Plan) error {
	raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	c := tls.Client(Wrap(raw, p), &tls.Config{ServerName: blockedSNI, InsecureSkipVerify: true})
	if err := c.Handshake(); err != nil {
		return err
	}
	data := make([]byte, 300<<10)
	_, _ = rand.Read(data)
	go func() { _, _ = c.Write(data) }()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if !bytes.Equal(got, data) {
		return errors.New("echo differs")
	}
	return nil
}

func TestPresetsAgainstDPI(t *testing.T) {
	srv := tlsEcho(t)
	segAddr, segBlocked := dpi(t, "segment", srv.Addr().String())
	recAddr, _ := dpi(t, "record", srv.Addr().String())

	if err := handshake(segAddr, nil); err == nil || *segBlocked == 0 {
		t.Fatal("the emulator must block a plain ClientHello")
	}
	if err := handshake(recAddr, nil); err == nil {
		t.Fatal("the record emulator must block a plain ClientHello")
	}
	// which presets get through which censor
	passRecord := map[string]bool{"sni-rec": true, "labels": true, "rec-chunks": true}
	for _, name := range Order {
		p, err := Build(Options{Profile: name})
		if err != nil {
			t.Fatal(name, err)
		}
		if p.DelayMin < 5*time.Millisecond { // the emulator reads "one segment" by timing
			p.DelayMin, p.DelayMax = 5*time.Millisecond, 8*time.Millisecond
		}
		if err := handshake(segAddr, p); err != nil {
			t.Errorf("%s: segment DPI: %v", name, err)
		}
		err = handshake(recAddr, p)
		if passRecord[name] && err != nil {
			t.Errorf("%s: record DPI should pass: %v", name, err)
		}
		if !passRecord[name] && err == nil {
			t.Errorf("%s: record DPI should still block (no record split)", name)
		}
	}
}

// Records-only (one TCP write) still beats a censor that greps the raw first segment.
func TestRecordsWithoutSegments(t *testing.T) {
	srv := tlsEcho(t)
	segAddr, _ := dpi(t, "segment", srv.Addr().String())
	p, err := Build(Options{Profile: "sni-rec", Segments: bp(false)})
	if err != nil {
		t.Fatal(err)
	}
	if err := handshake(segAddr, p); err != nil {
		t.Fatal(err)
	}
}

// The pieces put back together must give the same bytes (plain split) or the same handshake (records).
func TestPiecesIntegrity(t *testing.T) {
	hello := captureHello(t)
	for _, name := range Order {
		p, _ := Build(Options{Profile: name})
		for i := 0; i < 50; i++ {
			pieces := p.Pieces(hello)
			if len(pieces) == 0 {
				t.Fatalf("%s: nothing split", name)
			}
			if !p.Records {
				if !bytes.Equal(bytes.Join(pieces, nil), hello) {
					t.Fatalf("%s: bytes changed", name)
				}
				continue
			}
			var payload []byte
			for _, r := range pieces {
				if r[0] != 0x16 || int(binary.BigEndian.Uint16(r[3:5])) != len(r)-5 {
					t.Fatalf("%s: broken record header", name)
				}
				payload = append(payload, r[5:]...)
			}
			if !bytes.Equal(payload, hello[5:]) {
				t.Fatalf("%s: handshake changed", name)
			}
			if bytes.Contains(pieces[0], []byte(blockedSNI)) && name != "rec-chunks" {
				t.Fatalf("%s: first piece still carries the whole SNI", name)
			}
		}
	}
}

// Non-TLS first write: SNI modes leave it alone, chunk modes split it without changing it.
func TestNonTLS(t *testing.T) {
	data := bytes.Repeat([]byte("GET / HTTP/1.1\r\n"), 20)
	sni, _ := Build(Options{Profile: "sni"})
	if sni.Pieces(data) != nil {
		t.Fatal("sni split must not touch non-TLS data")
	}
	ch, _ := Build(Options{Profile: "chunks"})
	if got := bytes.Join(ch.Pieces(data), nil); !bytes.Equal(got, data) {
		t.Fatal("chunks changed the data")
	}
}

// The slowest preset must stay well under a dial timeout, and pieces are capped.
func TestTimeBudget(t *testing.T) {
	hello := captureHello(t)
	for _, name := range Order {
		p, _ := Build(Options{Profile: name})
		pieces := p.Pieces(hello)
		if len(pieces) > p.MaxPieces+1 {
			t.Fatalf("%s: %d pieces", name, len(pieces))
		}
		if worst := time.Duration(len(pieces)) * p.DelayMax; worst > 3*time.Second {
			t.Fatalf("%s: up to %v of delays", name, worst)
		}
	}
	if _, err := Build(Options{Size: "0-5"}); err == nil {
		t.Fatal("bad size must be an error")
	}
	if _, err := Build(Options{Profile: "nope"}); err == nil {
		t.Fatal("unknown profile must be an error")
	}
	if _, err := Build(Options{Split: "sni", Segments: bp(false), Records: bp(false)}); err == nil {
		t.Fatal("a no-op plan must be an error")
	}
}

func TestRegistry(t *testing.T) {
	p, _ := Build(Options{Profile: "sni"})
	Register("[2001:db8::1]", 443, p)
	Register("Example.COM", 8443, p)
	if Lookup("[2001:db8::1]:443") != p || Lookup("example.com:8443") != p || Lookup("example.com:443") != nil {
		t.Fatal("lookup")
	}
}

// captureHello records a real ClientHello from crypto/tls.
func captureHello(t *testing.T) []byte {
	t.Helper()
	a, b := net.Pipe()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: blockedSNI, InsecureSkipVerify: true}).Handshake() }()
	buf := make([]byte, 4096)
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	b.Close()
	if tlsRecordEnd(buf[:n]) != n {
		t.Fatal("not a single record")
	}
	return buf[:n]
}
