//go:build tunnel && (linux || darwin)

package native

// The real tunnel of Linux and macOS: an interface, routes and DNS of this very machine. It changes the network for as long as it
// runs, so it is only for a machine that nobody works on: GitHub Actions. Root is needed.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func nameOf(c *Core) string {
	if x, ok := c.stack.dev.(interface{ interfaceName() string }); ok {
		return x.interfaceName()
	}
	return tunnelName
}

func there(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

func gone(t *testing.T, name string) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); there(name); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the interface is still there")
		}
	}
}

// ask a DNS server about a name, past everything that this process or the system remembers.
func ask(server, name string) (*mdns.Msg, error) {
	r, _, err := (&mdns.Client{Timeout: 5 * time.Second}).Exchange(question(name, mdns.TypeA), net.JoinHostPort(server, "53"))
	return r, err
}

// bySystem asks the way in which other programs of this system do.
func bySystem(name string) (string, error) {
	c := exec.Command("getent", "ahostsv4", name)
	if runtime.GOOS == "darwin" {
		c = exec.Command("dscacheutil", "-q", "host", "-a", "name", name)
	}
	out, err := c.CombinedOutput()
	if len(strings.TrimSpace(string(out))) == 0 {
		return "", errors.Join(errors.New("no address"), err)
	}
	return string(out), err
}

func state_(t *testing.T) {
	t.Helper()
	list := [][]string{{"ip", "rule"}, {"ip", "route", "show", "table", fmt.Sprint(tableForLog)}, {"ip", "route"}, {"resolvectl", "status"}}
	if runtime.GOOS == "darwin" {
		list = [][]string{{"ifconfig"}, {"netstat", "-rn", "-f", "inet"}, {"scutil", "--dns"}}
	}
	for _, x := range list {
		out, _ := exec.Command(x[0], x[1:]...).CombinedOutput()
		t.Logf("%s:\n%s", strings.Join(x, " "), out)
	}
}

func inOurNetwork(a netip.Addr) bool {
	list, _ := net.InterfaceAddrs()
	for _, x := range list {
		if n, ok := x.(*net.IPNet); ok && !ofTunnel(netip.MustParseAddr(n.IP.String())) && n.Contains(a.AsSlice()) {
			return true
		}
	}
	return false
}

func TestTunnel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("root is needed")
	}
	serverAt := freeAddress(t)
	server := begin(t, fmt.Sprintf(`{"log": {"level": "error"}, "dns": {"servers": [{"type": "local", "tag": "l"}]}, "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": %d}],
		"outbounds": [{"type": "direct", "tag": "direct"}], "route": {"final": "direct", "auto_detect_interface": true, "default_domain_resolver": "l"}}`, portOf(t, serverAt)))
	before, err := page("https://www.example.org/")
	if err != nil {
		t.Fatal("no internet without the tunnel: ", err)
	}
	if server.out.cards.main() == nil {
		t.Fatal("no network card leads to the internet")
	}
	network := server.out.network()
	was := systemServers()
	if len(was) == 0 {
		t.Fatal("the system has no DNS servers")
	}
	proxyAt, apiAt := freeAddress(t), freeAddress(t)
	config := func(rules string) string {
		return tunnelConfig(portOf(t, proxyAt), portOf(t, serverAt), apiAt, rules, `"192.0.2.0/24", "198.18.0.0/15"`)
	}
	begun := time.Now()
	c := begin(t, config(""))
	name := nameOf(c)
	t.Logf("%s is up after %s, DNS of the network: %v", name, time.Since(begun).Round(time.Millisecond), was)
	state_(t)

	t.Run("the way past the tunnel", func(t *testing.T) {
		for who, x := range map[string]*Core{"the server": server, "the core": c} {
			for _, to := range []string{"1.1.1.1:443", "9.9.9.9:53"} {
				conn, err := x.out.one(t.Context(), netip.MustParseAddrPort(to))
				if err != nil {
					t.Errorf("%s to %s: %v; the card: %d of %v", who, to, err, x.out.card(netip.MustParseAddrPort(to).Addr()), x.out.cards.table())
					continue
				}
				if ofTunnel(netip.MustParseAddrPort(conn.LocalAddr().String()).Addr()) {
					t.Errorf("%s to %s: from %s", who, to, conn.LocalAddr())
				}
				_ = conn.Close()
			}
		}
	})
	t.Run("through the server", func(t *testing.T) {
		_, _, seen := server.places()
		if _, err := page("https://www.example.com/"); err != nil {
			t.Fatal(err)
		}
		if _, _, now := server.places(); now == seen {
			t.Fatal("the server has seen nothing")
		}
	})
	t.Run("past the server", func(t *testing.T) {
		vpn, _, _ := c.places()
		got, err := page("https://www.example.org/")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(before) {
			t.Fatalf("%d bytes, not %d", len(got), len(before))
		}
		now, _, _ := c.places()
		if now["direct"].Down == vpn["direct"].Down || now["direct"].Down < int64(len(got)) {
			t.Fatalf("%v, before: %v", now, vpn)
		}
	})
	t.Run("whose connection", func(t *testing.T) {
		self, _ := os.Executable()
		conn, err := net.DialTimeout("tcp", "www.example.com:443", 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte{0x16, 3, 1})
		time.Sleep(time.Second)
		for _, x := range c.snapshot().Connections {
			if path := x.Metadata["processPath"]; path != "" && strings.HasSuffix(path, self[strings.LastIndexByte(self, '/'):]) {
				return
			}
		}
		b, _ := json.Marshal(c.snapshot())
		t.Fatalf("%s is not in %s", self, b)
	})
	t.Run("names", func(t *testing.T) {
		asked := []string{"9.9.9.9"} // whoever is asked, we answer
		if near := inOurNetwork(was[0].Addr()); runtime.GOOS != "darwin" || !near {
			asked = append(asked, was[0].Addr().String())
		} else { // in macOS the network of the card is a nearer route than the tunnel: only a program that asks the router by itself gets there
			t.Logf("%s is in the network of the card", was[0].Addr())
		}
		for _, whom := range asked {
			if r, err := ask(whom, "x.ads.example.com"); err != nil || r.Rcode != mdns.RcodeNameError {
				t.Errorf("%s: a blocked name: %v %v", whom, r, err)
			}
			if r, err := ask(whom, "www.example.com"); err != nil || len(r.Answer) == 0 {
				t.Errorf("%s: %v %v", whom, r, err)
			}
		}
		if out, err := bySystem("x.ads.example.com"); err == nil {
			t.Error("the system knows the address of a blocked name: ", out)
		}
		if out, err := bySystem("www.example.com"); err != nil {
			t.Error("the system does not find a name: ", out, err)
		}
		if now := systemServers(); len(now) == 0 || now[0] != was[0] {
			t.Errorf("the servers of the network are %v, not %v", now, was)
		}
		time.Sleep(routesEvery) // somebody has already talked to 1.1.1.1 past the tunnel
		if now := c.out.network(); now != network {
			t.Errorf("the network is %q, not %q: all connections would be closed", now, network)
		}
	})
	t.Run("another config on the fly", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", "www.example.com:80", 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		head := func() error {
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.WriteString(conn, "HEAD / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"); err != nil {
				return err
			}
			_, err := conn.Read(make([]byte, 4096))
			return err
		}
		if err := head(); err != nil {
			t.Fatal(err)
		}
		if err := c.Reload([]byte(config(`, {"domain_suffix": ["closed.example"], "action": "reject"}`))); err != nil {
			t.Fatal(err)
		}
		if err := head(); err != nil {
			t.Fatal("a connection that has nothing to do with the change is broken: ", err)
		}
	})
	t.Run("a dead server does not open the direct way", func(t *testing.T) {
		_ = server.Close()
		seen, _, _ := c.places()
		if _, err := page("https://www.example.com/"); err == nil {
			t.Fatal("the page has opened without the server")
		}
		if now, _, _ := c.places(); now["direct"].Down != seen["direct"].Down {
			t.Fatal("something went directly")
		}
		if _, err := page("https://www.example.org/"); err != nil {
			t.Fatal("the direct way does not work without the server: ", err)
		}
	})

	begun = time.Now()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	t.Logf("the tunnel is down after %s", time.Since(begun).Round(time.Millisecond))
	gone(t, name)
	clean(t)
	again := begin(t, config("")) // once more
	name = nameOf(again)
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}
	gone(t, name)
	clean(t)
}

// clean: the network is as if there had been no tunnel.
func clean(t *testing.T) {
	t.Helper()
	time.Sleep(time.Second) // the system looks at its DNS servers anew
	if _, err := page("https://www.example.org/"); err != nil {
		state_(t)
		t.Fatal("the internet is gone together with the tunnel: ", err)
	}
	if out, err := bySystem("www.example.net"); err != nil {
		state_(t)
		t.Fatal("the system does not find names any more: ", out, err)
	}
	if left := leftovers(); left != "" {
		t.Fatal("something of the tunnel is left: ", left)
	}
}

// TestTunnelKilled: the core is killed, and the internet of this machine goes on.
func TestTunnelKilled(t *testing.T) {
	if os.Getenv("TUNNEL_CHILD") != "" {
		config := strings.Replace(tunnelConfig(portOf(t, freeAddress(t)), 9, freeAddress(t), "", ""), `"default": "Server"`, `"default": "direct"`, 1)
		c := begin(t, config)
		fmt.Println("UP", nameOf(c))
		time.Sleep(time.Minute)
		return
	}
	self, _ := os.Executable()
	child := exec.Command(self, "-test.run", "^TestTunnelKilled$", "-test.v")
	child.Env = append(os.Environ(), "TUNNEL_CHILD=1")
	child.Stderr = os.Stderr
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	name := ""
	for s := bufio.NewScanner(out); name == "" && s.Scan(); {
		name, _ = strings.CutPrefix(s.Text(), "UP ")
		if name == s.Text() {
			name = ""
		}
	}
	if name == "" {
		_ = child.Process.Kill()
		t.Fatal("the core has not started")
	}
	if _, err := page("https://www.example.com/"); err != nil {
		t.Error("through the tunnel: ", err)
	}
	if out, err := bySystem("x.ads.example.com"); err == nil {
		t.Error("names go past the tunnel: ", out)
	}
	_ = child.Process.Kill()
	_ = child.Wait()
	gone(t, name)
	time.Sleep(2 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for {
		if _, err = page("https://www.example.org/"); err == nil {
			if _, err = bySystem("www.example.net"); err == nil {
				return
			}
		}
		select {
		case <-ctx.Done():
			state_(t)
			t.Fatal("the internet is gone together with the killed core: ", err)
		case <-time.After(time.Second):
		}
	}
}
