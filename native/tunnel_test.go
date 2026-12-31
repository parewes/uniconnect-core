//go:build tunnel

package native

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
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

// answerAll is a SOCKS5 server that answers for every site by itself and hangs up first.
func answerAll(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			b := make([]byte, 64)
			if _, err := io.ReadFull(c, b[:2]); err != nil {
				return
			}
			if _, err := io.ReadFull(c, b[2:2+b[1]]); err != nil {
				return
			}
			_, _ = c.Write([]byte{5, 0})
			if _, err := io.ReadFull(c, b[:10]); err != nil || b[3] != 1 { // the address is IPv4
				return
			}
			_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}
		}()
	}
}

// A program that opens thousands of connections one after another gets ports that have just been in use. None of them may hang.
func TestTunnelManyCalls(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go answerAll(l)
	begin(t, tunnelConfig(portOf(t, freeAddress(t)), portOf(t, l.Addr().String()), freeAddress(t), "", `"192.0.2.0/24", "198.18.0.0/15"`))
	const workers, calls = 8, 1500
	late := 500 * time.Millisecond
	if runtime.GOOS == "darwin" { // every call looks for its program in the list of all sockets, and here are thousands of closed ones
		late = 2 * time.Second
	}
	var (
		wg           sync.WaitGroup
		mu           sync.Mutex
		slow, failed int
		most         time.Duration
		last         error
	)
	call := func() (err error) {
		c, err := net.DialTimeout("tcp4", "198.51.100.7:80", 3*time.Second)
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err = io.WriteString(c, "GET / HTTP/1.1\r\nHost: 198.51.100.7\r\nConnection: close\r\n\r\n"); err == nil {
			_, err = io.ReadAll(c)
		}
		return err
	}
	begun := time.Now()
	for range workers {
		wg.Go(func() {
			for range calls {
				if time.Since(begun) > 90*time.Second {
					return
				}
				at := time.Now()
				err := call()
				took := time.Since(at)
				mu.Lock()
				most = max(most, took)
				if err != nil {
					failed, last = failed+1, err
				} else if took > late {
					slow++
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	t.Logf("%d calls in %s, the longest one took %s", workers*calls, time.Since(begun).Round(time.Millisecond), most.Round(time.Millisecond))
	if slow+failed > 0 {
		t.Errorf("%d calls hung for more than %s, %d failed: %v", slow, late, failed, last)
	}
}
