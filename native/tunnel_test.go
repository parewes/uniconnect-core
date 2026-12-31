//go:build tunnel

package native

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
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
