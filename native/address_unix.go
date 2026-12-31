//go:build !windows

package native

import "net"

// addressOut is the address that this machine would reach the internet from. Nothing is sent.
func addressOut() string {
	look := func(network, to string) string {
		c, err := net.Dial(network, to)
		if err != nil {
			return ""
		}
		defer c.Close()
		host, _, _ := net.SplitHostPort(c.LocalAddr().String())
		return host
	}
	if s := look("udp4", "1.1.1.1:53"); s != "" {
		return s
	}
	return look("udp6", "[2606:4700:4700::1111]:53")
}
