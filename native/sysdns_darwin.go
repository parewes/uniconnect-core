package native

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"
)

func forTunnel(a netip.Addr) bool { return ofTunnel(a) }

// systemServers are those of the network card that leads to the internet. What the system uses for everything is our tunnel now.
func systemServers() (out []netip.AddrPort) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	card := uint32(0)
	if r := (&cards{}).main(); r != nil {
		card = r.card
	}
	if text, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--dns").Output(); err == nil {
		out = serversOf(string(text), card)
	}
	if len(out) == 0 {
		out, _ = serversIn(resolvConf)
	}
	return
}

// serversOf a card in what scutil --dns says: at its end there are the servers of every card apart.
func serversOf(text string, card uint32) (out []netip.AddrPort) {
	whole, apart, _ := strings.Cut(text, "(for scoped queries)")
	var servers, any []netip.AddrPort
	mine := false
	end := func() {
		if mine {
			out = append(out, servers...)
		}
		any, servers, mine = append(any, servers...), nil, false
	}
	for line := range strings.Lines(apart + "\nresolver\n" + whole) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), " : ")
		switch name = strings.TrimSpace(name); {
		case strings.HasPrefix(name, "resolver"):
			end()
		case strings.HasPrefix(name, "nameserver"):
			if a, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil && !forTunnel(a) {
				if s := netip.AddrPortFrom(a, 53); !slices.Contains(out, s) {
					servers = append(servers, s)
				}
			}
		case name == "if_index":
			mine = strings.HasPrefix(value, fmt.Sprint(card)+" ")
		}
	}
	end()
	if len(out) == 0 {
		return slices.Compact(any)
	}
	return out
}
