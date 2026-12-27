package tuic

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/apernet/quic-go"

	"github.com/parewes/uniconnect-core/v2/uni"
	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

const (
	testID   = "b831381d-6324-4d53-ad4f-8cda48b30811"
	testPass = "secret"
	testName = "test.local"
)

// server is as much of TUIC v5 as the test needs: it checks the token and echoes the streams. The protocol itself is
// checked against sing-box, see unicore/native_test.go: from there one cannot see whether 0-RTT was used.
type server struct {
	pc   *net.UDPConn
	tr   *quic.Transport
	port uint16
}

func serve(t *testing.T, cert tls.Certificate, port uint16) *server {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		t.Fatal(err)
	}
	s := &server{pc: pc, tr: &quic.Transport{Conn: pc}, port: uint16(pc.LocalAddr().(*net.UDPAddr).Port)}
	// the keys of the session tickets are made for each config: another server does not know the tickets of this one
	l, err := s.tr.ListenEarly(&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13},
		&quic.Config{Allow0RTT: true, EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
	return s
}

func (s *server) stop() {
	_ = s.tr.Close()
	_ = s.pc.Close()
}

func handle(c *quic.Conn) {
	id, _ := wire.UUID(testID)
	in := make(chan struct{})
	go func() {
		st, err := c.AcceptUniStream(c.Context())
		if err != nil {
			return
		}
		got, _ := io.ReadAll(io.LimitReader(st, 100))
		select {
		case <-c.HandshakeComplete():
		case <-c.Context().Done():
			return
		}
		state := c.ConnectionState().TLS
		token, err := state.ExportKeyingMaterial(string(id[:]), []byte(testPass), 32)
		if err == nil && bytes.Equal(got, append(append([]byte{version, commandAuth}, id[:]...), token...)) {
			close(in)
		}
	}()
	for {
		st, err := c.AcceptStream(c.Context())
		if err != nil {
			return
		}
		go func() {
			defer st.Close()
			head := make([]byte, 2)
			if _, err := io.ReadFull(st, head); err != nil || head[0] != version || head[1] != commandConnect {
				return
			}
			if _, err := wire.ReadHostPort(st, wire.TUIC); err != nil {
				return
			}
			select {
			case <-in:
			case <-c.Context().Done():
				return
			}
			_, _ = io.Copy(st, st)
		}()
	}
}

func certificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{testName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func echo(o uni.Outbound) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := o.DialTCP(ctx, uni.NewTarget("example.com", 80))
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	out, got := make([]byte, 5000), make([]byte, 5000)
	_, _ = rand.Read(out)
	if _, err := c.Write(out); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if !bytes.Equal(got, out) {
		return errors.New("other bytes came back")
	}
	return nil
}

func TestEarlyData(t *testing.T) {
	cert := certificate(t)
	first := serve(t, cert, 0)
	defer first.stop()
	o, err := New(Config{Server: uni.NewTarget("127.0.0.1", first.port), ID: testID, Password: testPass, EarlyData: true, UDPStreams: true,
		TLS: tlsx.Config{ServerName: testName, Insecure: true}}, &uni.Direct{})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	c := o.(*client)
	current := func() *session {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s, err := c.shared.Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-s.HandshakeComplete():
		case <-s.Context().Done():
			t.Fatal(context.Cause(s.Context()))
		}
		return s
	}
	drop := func() {
		s := current()
		_ = s.Close()
		<-s.Context().Done()
	}

	if err := echo(o); err != nil {
		t.Fatal(err)
	}
	if current().ConnectionState().Used0RTT {
		t.Fatal("0-RTT in the first connection: there is nothing to resume yet")
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) { // the ticket comes after the handshake
		if s, ok := c.tls.ClientSessionCache.Get(testName); ok && s != nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no session ticket")
		}
	}
	drop()
	if err := echo(o); err != nil {
		t.Fatal(err)
	}
	if !current().ConnectionState().Used0RTT {
		t.Fatal("the second connection did not use 0-RTT")
	}

	// The server is restarted and does not know the ticket. What was sent before its answer may be lost, not more.
	drop()
	first.stop()
	second := serve(t, cert, first.port)
	defer second.stop()
	if err := echo(o); err != nil && !errors.Is(err, quic.Err0RTTRejected) {
		t.Fatal(err)
	}
	s := current()
	if s.ConnectionState().Used0RTT {
		t.Fatal("0-RTT with a server that does not know the ticket")
	}
	if err := echo(o); err != nil {
		t.Fatalf("after the refusal: %v", err)
	}
	if current() != s {
		t.Fatal("the connection was thrown away")
	}
}
