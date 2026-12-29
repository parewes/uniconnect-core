package native

import (
	"net"
	"os"
	"strings"
	"testing"
)

// The program that has opened a connection is found by its socket.
func TestWhoseConnection(t *testing.T) {
	if !findsPrograms {
		t.Skip("not in this system")
	}
	own, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	own = longPath(own)
	c := &Core{}
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		l, err := net.Listen("tcp", address)
		if err != nil {
			t.Log(err) // there is no IPv6 here
			continue
		}
		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		path, pid := c.programOf("tcp", conn.LocalAddr().(*net.TCPAddr).AddrPort(), l.Addr().(*net.TCPAddr).AddrPort())
		if !strings.EqualFold(path, own) || pid != uint32(os.Getpid()) {
			t.Errorf("%s: %q, %d", address, path, pid)
		}
		_ = conn.Close()
		_ = l.Close()
	}
	for _, address := range []string{"127.0.0.1:0", "0.0.0.0:0"} {
		p, err := net.ListenPacket("udp4", address)
		if err != nil {
			t.Fatal(err)
		}
		at := p.LocalAddr().(*net.UDPAddr)
		at.IP = net.IPv4(127, 0, 0, 1)
		if path, _ := c.programOf("udp", at.AddrPort(), at.AddrPort()); !strings.EqualFold(path, own) {
			t.Errorf("udp %s: %q", address, path)
		}
		_ = p.Close()
	}
	gone, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	at := gone.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = gone.Close()
	if path, _ := c.programOf("udp", at, at); path != "" {
		t.Errorf("a socket that is closed is of %q", path)
	}
}
