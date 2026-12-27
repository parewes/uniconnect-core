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
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	awg3 "github.com/metacubex/amneziawg-go/device"
	awg "github.com/metacubex/amneziawg-go/device_v1"
	"github.com/metacubex/wireguard-go/conn"
	"github.com/metacubex/wireguard-go/device"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"

	"github.com/parewes/uniconnect-core/v2/uni"
)

func pair(t *testing.T) (private, public []byte) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.Bytes(), k.PublicKey().Bytes()
}

// TestTunnel talks to a server made of the same library: WireGuard, AmneziaWG with the parameters of 1.x and of 2.0
// (ranges, S3, S4, I1) and version 3. Plain WireGuard is also checked against sing-box, see unicore/native_test.go.
func TestTunnel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the server listens on all addresses: the firewall would ask about it")
	}
	b64 := base64.StdEncoding.EncodeToString
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	for name, a := range map[string]*Amnezia{
		"wireguard":     nil,
		"amneziawg-1":   {JC: 4, JMin: 40, JMax: 70, S1: 15, S2: 40, H1: "1234567", H2: "2345678", H3: "3456789", H4: "4567890"},
		"amneziawg-2.0": {JC: 4, JMin: 40, JMax: 70, S1: 15, S2: 40, S3: 20, S4: 10, H1: "100000-200000", H2: "300000-400000", H3: "500000-600000", H4: "700000-800000", I1: "<b 0xc0ff><r 30>"},
		"amneziawg-3":   {Version: 3, JC: 4, JMin: 40, JMax: 70, S1: 15, S2: 40, S3: 20, S4: 12, H1: "100000-200000", H2: "300000-400000", H3: "500000-600000", H4: "700000-800000", HeaderProtectionKey: b64(psk)},
	} {
		t.Run(name, func(t *testing.T) {
			if raceDetector && a != nil && a.Version != 3 && a.S4 > 0 {
				t.Skip("amneziawg-go 1.x–2.0 shares a random generator between its goroutines: at worst they get the same numbers")
			}
			serverPrivate, serverPublic := pair(t)
			clientPrivate, clientPublic := pair(t)
			stack, err := newStack([]netip.Prefix{netip.MustParsePrefix("10.9.0.1/32")}, 1408)
			if err != nil {
				t.Fatal(err)
			}
			quiet := &device.Logger{Verbosef: device.DiscardLogf, Errorf: t.Logf}
			setup := "private_key=" + hex.EncodeToString(serverPrivate) + "\n"
			if a != nil {
				if err := a.write(func(k, v string) { setup += k + "=" + v + "\n" }); err != nil {
					t.Fatal(err)
				}
			}
			setup += fmt.Sprintf("listen_port=0\npublic_key=%s\npreshared_key=%s\nallowed_ip=10.9.0.2/32\n", hex.EncodeToString(clientPublic), hex.EncodeToString(psk))
			listener := &listenBind{Bind: conn.NewStdNetBind()}
			var server engine
			if a != nil && a.Version == 3 {
				server = awg3.NewDevice(stack, listener, quiet, 0)
			} else {
				server = awg.NewDevice(stack, listener, quiet, 0)
			}
			defer server.Close()
			if err := server.IpcSet(setup); err != nil {
				t.Fatal(err)
			}
			if err := server.Up(); err != nil {
				t.Fatal(err)
			}
			for end := time.Now().Add(5 * time.Second); listener.port() == 0; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatal("the server does not listen")
				}
			}

			body := make([]byte, 300<<10)
			_, _ = rand.Read(body)
			at := tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFromSlice([]byte{10, 9, 0, 1}), Port: 80}
			l, err := gonet.ListenTCP(stack.stack, at, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					_, _ = c.Write(body)
					_ = c.Close()
				}
			}()
			echo, err := gonet.DialUDP(stack.stack, &at, nil, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				b := make([]byte, 2048)
				for {
					n, from, err := echo.ReadFrom(b)
					if err != nil {
						return
					}
					_, _ = echo.WriteTo(b[:n], from)
				}
			}()

			o, err := New(Config{PrivateKey: b64(clientPrivate), Addresses: []string{"10.9.0.2"}, Amnezia: a,
				Peers: []Peer{{Server: uni.NewTarget("127.0.0.1", listener.port()), PublicKey: b64(serverPublic), PreSharedKey: b64(psk)}},
				Resolve: func(context.Context, string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil
				}}, &uni.Direct{})
			if err != nil {
				t.Fatal(err)
			}
			defer o.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			c, err := o.DialTCP(ctx, uni.NewTarget("10.9.0.1", 80))
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(c)
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("tcp: %d bytes of %d, %v", len(got), len(body), err)
			}
			name := uni.NewTarget("echo.test", 80)
			pc, err := o.ListenUDP(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			_ = pc.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := pc.WriteTo(body[:1000], name); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 2048)
			if n, from, err := pc.ReadFrom(b); err != nil || from != name || !bytes.Equal(b[:n], body[:1000]) {
				t.Fatalf("udp: %d bytes from %s, %v", n, from, err)
			}
		})
	}
}

// listenBind remembers which port it has got.
type listenBind struct {
	conn.Bind
	got atomic.Uint32
}

func (b *listenBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	b.got.Store(uint32(actual))
	return fns, actual, err
}

func (b *listenBind) port() uint16 { return uint16(b.got.Load()) }

func TestHeaderProtectionNeedsPadding(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	_, err := New(Config{PrivateKey: key, Addresses: []string{"10.9.0.2"}, Peers: []Peer{{Server: uni.NewTarget("h", 1), PublicKey: key}},
		Amnezia: &Amnezia{Version: 3, S1: 15, S2: 15, HeaderProtectionKey: key}}, &uni.Direct{})
	if err == nil {
		t.Fatal("accepted")
	}
}
