//go:build linux || darwin || windows

package native

import (
	"net/netip"
	"testing"
	"time"
)

// macOS notes every address that somebody has talked to as a route of its own. The network is the same as before.
func TestMainCard(t *testing.T) {
	route := func(to string, card uint32) cardRoute { return cardRoute{to: netip.MustParsePrefix(to), card: card} }
	c := &cards{loaded: time.Now().Add(time.Hour), routes: []cardRoute{
		route("1.1.1.1/32", 7), route("2606:4700:4700::1111/128", 7), route("1.0.0.0/8", 8), route("0.0.0.0/0", 4), route("::/0", 5)}}
	if r := c.main(); r == nil || r.card != 4 {
		t.Fatalf("%v", r)
	}
	c.routes = c.routes[:3]
	if r := c.main(); r != nil {
		t.Fatalf("no route leads to the internet, but there is %v", r)
	}
	c.routes = append(c.routes, route("::/0", 5))
	if r := c.main(); r == nil || r.card != 5 {
		t.Fatalf("%v", r)
	}
}
