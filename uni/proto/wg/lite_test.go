//go:build lite

package wg

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/wireguard-go/conn"
	"github.com/metacubex/wireguard-go/device"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"

	"github.com/parewes/uniconnect-core/v2/uni"
)

// heard remembers which port it has got.
type heard struct {
	conn.Bind
	port atomic.Uint32
}

func (b *heard) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	b.port.Store(uint32(actual))
	return fns, actual, err
}

// TestPlainTunnel: many servers with keys of their own, because what fails with some keys or once in a while is easy to miss.
func TestPlainTunnel(t *testing.T) {
	for i := range 40 {
		t.Run(fmt.Sprint(i), plainTunnel)
	}
}

func plainTunnel(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	pair := func() (private, public []byte) {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k.Bytes(), k.PublicKey().Bytes()
	}
	serverPrivate, serverPublic := pair()
	clientPrivate, clientPublic := pair()
	s, err := newStack([]netip.Prefix{netip.MustParsePrefix("10.9.0.1/32")}, 1408)
	if err != nil {
		t.Fatal(err)
	}
	bind := &heard{Bind: conn.NewStdNetBind()}
	server := device.NewDevice(s, bind, &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}, 0)
	defer server.Close()
	if err := server.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=10.9.0.2/32\n", hex.EncodeToString(serverPrivate), hex.EncodeToString(clientPublic))); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); bind.port.Load() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the server does not listen")
		}
	}
	body := make([]byte, 200<<10)
	_, _ = rand.Read(body)
	l, err := gonet.ListenTCP(s.stack, tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFromSlice([]byte{10, 9, 0, 1}), Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write(body)
		_ = c.Close()
	}()
	o, err := New(Config{PrivateKey: b64(clientPrivate), Addresses: []string{"10.9.0.2"}, Peers: []Peer{{Server: uni.NewTarget("127.0.0.1", uint16(bind.port.Load())), PublicKey: b64(serverPublic)}}}, &uni.Direct{})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	c, err := o.DialTCP(ctx, uni.NewTarget("10.9.0.1", 80))
	if err != nil {
		t.Fatalf("server key %s, client key %s: %v", b64(serverPrivate), b64(clientPrivate), err) // made for this test only
	}
	if got, err := io.ReadAll(c); err != nil || !bytes.Equal(got, body) {
		t.Fatalf("%d bytes of %d, %v", len(got), len(body), err)
	}
}

func TestNoAmnezia(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := New(Config{PrivateKey: key, Addresses: []string{"10.9.0.2"}, Peers: []Peer{{Server: uni.NewTarget("h", 1), PublicKey: key}}, Amnezia: &Amnezia{JC: 4}}, &uni.Direct{}); err == nil {
		t.Fatal("accepted")
	}
}
