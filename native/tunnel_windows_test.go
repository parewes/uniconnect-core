//go:build tunnel

package native

// The real tunnel of Windows: a network card, routes, DNS and filters of this very machine. It changes the network for as long
// as it runs, so it is only for a machine that nobody works on: GitHub Actions. An administrator is needed.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

const tunnelName = "UniConnectTest"

func tunnelConfig(proxyPort, serverPort int, apiAddress, rules, exclude string) string {
	return fmt.Sprintf(`{
	"log": {"level": "info", "timestamp": true},
	"dns": {"servers": [{"type": "tcp", "tag": "dns-remote", "server": "1.1.1.1", "detour": "proxy"}, {"type": "local", "tag": "dns-local"}],
		"rules": [{"domain_suffix": ["example.org"], "server": "dns-local"}, {"domain_suffix": ["ads.example.com"], "action": "predefined", "rcode": "NXDOMAIN"}], "final": "dns-remote", "strategy": "ipv4_only"},
	"inbounds": [
		{"type": "tun", "tag": "in-tun", "interface_name": %q, "mtu": 9000, "address": ["198.18.0.1/30"], "auto_route": true, "strict_route": true, "stack": "mixed", "route_exclude_address": [%s]},
		{"type": "http", "tag": "in-http", "listen": "127.0.0.1", "listen_port": %d}],
	"outbounds": [{"type": "socks", "tag": "Server", "server": "127.0.0.1", "server_port": %d, "version": "5"},
		{"type": "selector", "tag": "proxy", "outbounds": ["Server", "direct"], "default": "Server"}, {"type": "direct", "tag": "direct"}],
	"route": {"rules": [{"action": "sniff", "sniffer": ["dns", "http", "tls"]}, {"protocol": "dns", "action": "hijack-dns"}, {"ip_is_private": true, "outbound": "direct"}, {"domain_suffix": ["example.org"], "outbound": "direct"}%s,
			{"network": "udp", "port": [443], "action": "reject"}],
		"final": "proxy", "auto_detect_interface": true, "default_domain_resolver": "dns-local", "find_process": true},
	"experimental": {"clash_api": {"external_controller": %q, "secret": "x"}}}`, tunnelName, exclude, proxyPort, serverPort, rules, apiAddress)
}

func portOf(t *testing.T, address string) int {
	t.Helper()
	a, err := net.ResolveTCPAddr("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	return a.Port
}

func begin(t *testing.T, config string) *Core {
	t.Helper()
	dir := filepath.Join(os.TempDir(), "uniconnect-tunnel-test") // not t.TempDir: the driver is in use until the program ends
	c, err := New(Options{Config: []byte(config), Memory: MemoryOptions{Keep: true}, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func page(link string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func interfaceIndex() int {
	i, err := net.InterfaceByName(tunnelName)
	if err != nil {
		return 0
	}
	return i.Index
}

func TestTunnel(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("an administrator is needed")
	}
	serverAt := freeAddress(t)
	// the server is another core on the same machine; what it opens has to go past the tunnel of the first one
	server := begin(t, fmt.Sprintf(`{"log": {"level": "error"}, "dns": {"servers": [{"type": "local", "tag": "l"}]}, "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": %d}],
		"outbounds": [{"type": "direct", "tag": "direct"}], "route": {"final": "direct", "auto_detect_interface": true, "default_domain_resolver": "l"}}`, portOf(t, serverAt)))
	before, err := page("https://www.example.org/")
	if err != nil {
		t.Fatal("no internet without the tunnel: ", err)
	}
	card := server.out.cards.main()
	if card == nil {
		t.Fatal("no network card leads to the internet")
	}
	proxyAt, apiAt := freeAddress(t), freeAddress(t)
	config := func(rules string) string {
		return tunnelConfig(portOf(t, proxyAt), portOf(t, serverAt), apiAt, rules, `"192.0.2.0/24"`)
	}
	begun := time.Now()
	c := begin(t, config(""))
	t.Logf("the tunnel is up after %s", time.Since(begun).Round(time.Millisecond))
	index := interfaceIndex()
	if index == 0 {
		t.Fatal("there is no interface")
	}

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
		found := false
		for _, x := range c.snapshot().Connections {
			found = found || strings.EqualFold(x.Metadata["processPath"], longPath(self))
		}
		if !found {
			b, _ := json.Marshal(c.snapshot())
			t.Fatalf("%s is not in %s", self, b)
		}
	})
	t.Run("names", func(t *testing.T) {
		if _, err := net.DefaultResolver.LookupHost(t.Context(), "x.ads.example.com"); err == nil {
			t.Fatal("a blocked name has an address")
		}
		out, err := exec.Command("nslookup", "www.example.com", "9.9.9.9").CombinedOutput() // whoever is asked, we answer
		if err != nil || !strings.Contains(string(out), "Address") {
			t.Fatalf("%v: %s", err, out)
		}
	})
	t.Run("nobody asks DNS past the tunnel", func(t *testing.T) {
		i, err := net.InterfaceByIndex(int(card.card))
		if err != nil {
			t.Fatal(err)
		}
		local := ""
		list, _ := i.Addrs()
		for _, a := range list {
			if n := a.(*net.IPNet); n.IP.To4() != nil {
				local = n.IP.String()
			}
		}
		ask := func(link string) error {
			return exec.Command("curl.exe", "-s", "-o", "NUL", "--connect-timeout", "5", "--max-time", "8", "--interface", local, link).Run()
		}
		// the same way out on another port shows that the check itself works
		var code *exec.ExitError
		if err := ask("http://1.1.1.1/"); err != nil {
			t.Logf("curl past the tunnel on port 80: %v", err)
		}
		if err := ask("telnet://1.1.1.1:53"); !errors.As(err, &code) || code.ExitCode() != 7 && code.ExitCode() != 28 {
			t.Fatalf("somebody has got through: %v", err)
		}
	})
	t.Run("QUIC is refused at once", func(t *testing.T) {
		// Go does not show such an answer of the network, other programs see it
		script := `$u = New-Object Net.Sockets.UdpClient; $u.Client.ReceiveTimeout = 2000; $u.Connect('1.1.1.1', 443); $e = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
$t = [Diagnostics.Stopwatch]::StartNew(); foreach ($i in 1..3) { try { [void]$u.Send([byte[]](1..200), 200); [void]$u.Receive([ref]$e) } catch { $x = $_.Exception.GetBaseException(); if ($x.ErrorCode -eq 10054) { "refused after $($t.ElapsedMilliseconds) ms"; exit 0 } } }; "error $($x.ErrorCode)"; exit 1`
		try := func() (string, error) {
			out, err := exec.Command("powershell.exe", "-NoProfile", "-Command", script).CombinedOutput()
			return strings.TrimSpace(string(out)), err
		}
		out, err := try()
		if err == nil {
			t.Log(out)
			return
		}
		// whose fault it is: ours or the firewall's
		if off, err := exec.Command("netsh", "advfirewall", "set", "allprofiles", "state", "off").CombinedOutput(); err != nil {
			t.Fatalf("%s; %v: %s", out, err, off)
		}
		defer exec.Command("netsh", "advfirewall", "set", "allprofiles", "state", "on").Run()
		if out, err = try(); err != nil {
			t.Fatalf("nobody says that it is refused, without the firewall either: %v: %s", err, out)
		}
		t.Log("the firewall of Windows hides the refusal, a browser waits for its own time; without the firewall: ", out)
	})
	t.Run("another config on the fly", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", "www.example.com:80", 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		ask := func() error {
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.WriteString(conn, "HEAD / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"); err != nil {
				return err
			}
			_, err := conn.Read(make([]byte, 4096))
			return err
		}
		if err := ask(); err != nil {
			t.Fatal(err)
		}
		if err := c.Reload([]byte(config(`, {"domain_suffix": ["closed.example"], "action": "reject"}`))); err != nil {
			t.Fatal(err)
		}
		if interfaceIndex() != index {
			t.Fatal("the interface is another one")
		}
		if err := ask(); err != nil {
			t.Fatal("a connection that has nothing to do with the change is broken: ", err)
		}
		var restart *RestartError
		if err := c.Reload([]byte(strings.Replace(config(""), `"mtu": 9000`, `"mtu": 1500`, 1))); !errors.As(err, &restart) {
			t.Fatalf("another tunnel: %v", err)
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
	for end := time.Now().Add(5 * time.Second); interfaceIndex() != 0; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the interface is still there")
		}
	}
	if _, err := page("https://www.example.org/"); err != nil {
		t.Fatal("the internet is gone together with the tunnel: ", err)
	}
	again := begin(t, config("")) // the same name once more
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}
}

// except has to give routes that Windows takes, all of them.
func TestTunnelExcept(t *testing.T) {
	apiAt := freeAddress(t)
	c := begin(t, tunnelConfig(portOf(t, freeAddress(t)), 9, apiAt, "", `"10.0.0.0/8", "203.0.113.7/32", "172.16.0.0/12"`))
	r := c.stack.dev.(*tunDevice).luid
	list, err := (&cards{}).ofTunnel(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) < 30 || slices.ContainsFunc(list, func(s string) bool { return strings.HasPrefix(s, "10.") }) {
		t.Fatal(list)
	}
}
