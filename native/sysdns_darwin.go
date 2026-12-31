package native

import (
	"context"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

func forTunnel(a netip.Addr) bool { return ofTunnel(a) }

// systemServers are those of the network: ours are in the store of the system under a key of their own.
func systemServers() (out []netip.AddrPort) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ask := exec.CommandContext(ctx, "/usr/sbin/scutil")
	ask.Stdin = strings.NewReader("show State:/Network/Global/DNS\nquit\n")
	text, err := ask.Output()
	if err == nil {
		out = globalServers(string(text))
	}
	if len(out) == 0 {
		out, _ = serversIn(resolvConf)
	}
	return
}

func globalServers(text string) (out []netip.AddrPort) {
	inside := false
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ServerAddresses"):
			inside = true
		case line == "}":
			inside = false
		case inside:
			_, value, _ := strings.Cut(line, " : ")
			if a, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil && !forTunnel(a) {
				out = append(out, netip.AddrPortFrom(a, 53))
			}
		}
	}
	return
}
