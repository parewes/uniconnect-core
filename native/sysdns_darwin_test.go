package native

import (
	"fmt"
	"testing"
)

func TestServersOfCard(t *testing.T) {
	const text = `DNS configuration

resolver #1
  nameserver[0] : 198.18.0.2
  flags    : Supplemental, Request A records

resolver #2
  search domain[0] : lan
  nameserver[0] : 192.168.64.1
  if_index : 7 (en0)
  flags    : Request A records

resolver #3
  domain   : local
  options  : mdns

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 10.0.0.1
  if_index : 9 (en5)
  flags    : Scoped, Request A records

resolver #2
  nameserver[0] : 192.168.64.1
  nameserver[1] : fe80::1%en0
  if_index : 7 (en0)
  flags    : Scoped, Request A records
`
	if got := fmt.Sprint(serversOf(text, 7)); got != "[192.168.64.1:53 [fe80::1%en0]:53]" {
		t.Error(got)
	}
	if got := fmt.Sprint(serversOf(text, 9)); got != "[10.0.0.1:53]" {
		t.Error(got)
	}
	if got := serversOf(text, 3); len(got) == 0 || forTunnel(got[0].Addr()) {
		t.Error(got)
	}
}
