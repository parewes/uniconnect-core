package native

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// How everything gets into the tunnel in Linux: tables of routes of our own and rules that say who looks into which. The table
// of the system stays as it was. The routes lead to our interface, so they are gone together with it even if the core has been
// killed; rules that point to an empty table change nothing, and the next start removes them.

const (
	tableAll = 0x5543 // "UC": what goes into the tunnel
	tableDNS = 0x5544
	markOwn  = 0x5543 // our own sockets: past the tunnel

	ruleOwn   = 8990 + iota - 3 // the numbers of the rules, in the order in which the system looks at them
	ruleDNS                     // whoever is asked, we answer
	ruleLocal                   // the networks of this machine, all but the default route
	ruleAll
)

const (
	rtaDst, rtaOIF, rtaTable                                               = 1, 4, 15
	fraPriority, fraMark, fraSuppress, fraTable, fraMask, fraProto, fraDst = 6, 10, 14, 15, 16, 22, 24
)

func attribute(b []byte, kind uint16, value []byte) []byte {
	n := 4 + len(value)
	b = binary.NativeEndian.AppendUint16(b, uint16(n))
	b = binary.NativeEndian.AppendUint16(b, kind)
	b = append(b, value...)
	return append(b, make([]byte, (4-n%4)%4)...)
}

func number(b []byte, kind uint16, value uint32) []byte {
	return attribute(b, kind, binary.NativeEndian.AppendUint32(nil, value))
}

// netlink asks the kernel to do something and waits for its answer.
func netlink(kind, flags uint16, body []byte) error {
	s, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	_ = unix.SetsockoptTimeval(s, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 3})
	b := binary.NativeEndian.AppendUint32(nil, uint32(unix.NLMSG_HDRLEN+len(body)))
	b = binary.NativeEndian.AppendUint16(b, kind)
	b = binary.NativeEndian.AppendUint16(b, unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags)
	b = binary.NativeEndian.AppendUint32(b, 1)
	b = binary.NativeEndian.AppendUint32(b, 0)
	if err := unix.Sendto(s, append(b, body...), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	in := make([]byte, 4096)
	for {
		n, _, err := unix.Recvfrom(s, in, 0)
		if err != nil {
			return err
		}
		if n >= unix.NLMSG_HDRLEN+4 && binary.NativeEndian.Uint16(in[4:]) == unix.NLMSG_ERROR {
			if e := int32(binary.NativeEndian.Uint32(in[unix.NLMSG_HDRLEN:])); e != 0 {
				return unix.Errno(-e)
			}
			return nil
		}
	}
}

func family(six bool) byte {
	if six {
		return unix.AF_INET6
	}
	return unix.AF_INET
}

func addRoute(to netip.Prefix, table uint32, index int) error {
	scope := byte(unix.RT_SCOPE_LINK)
	if to.Addr().Is6() {
		scope = unix.RT_SCOPE_UNIVERSE
	}
	b := []byte{family(to.Addr().Is6()), byte(to.Bits()), 0, 0, 0, unix.RTPROT_STATIC, scope, unix.RTN_UNICAST, 0, 0, 0, 0}
	if to.Bits() > 0 {
		b = attribute(b, rtaDst, to.Masked().Addr().AsSlice())
	}
	b = number(b, rtaTable, table)
	b = number(b, rtaOIF, uint32(index))
	return netlink(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, b)
}

// ourRules in the order of their numbers; the rest of a rule is who it is about.
func ourRules() []struct {
	number, table uint32
	about         []byte
} {
	port := binary.NativeEndian.AppendUint16(binary.NativeEndian.AppendUint16(nil, 53), 53)
	return []struct {
		number, table uint32
		about         []byte
	}{
		{ruleOwn, unix.RT_TABLE_MAIN, number(number(nil, fraMark, markOwn), fraMask, 0xffffffff)},
		{ruleDNS, tableDNS, attribute(nil, fraDst, port)},
		{ruleLocal, unix.RT_TABLE_MAIN, number(nil, fraSuppress, 0)},
		{ruleAll, tableAll, nil},
	}
}

func ruleMessage(six bool, table uint32, order uint32, about []byte) []byte {
	b := []byte{family(six), 0, 0, 0, 0, 0, 0, unix.FR_ACT_TO_TBL, 0, 0, 0, 0}
	b = number(b, fraPriority, order)
	b = number(b, fraTable, table)
	return append(b, about...)
}

// forget removes our rules, those of a core that has been killed too.
func forget() {
	for _, six := range []bool{false, true} {
		for _, r := range ourRules() {
			for range 8 {
				if netlink(unix.RTM_DELRULE, 0, ruleMessage(six, r.table, r.number, r.about)) != nil {
					break
				}
			}
		}
	}
}

type routesOf struct {
	once    sync.Once
	name    string
	strict  string // the card whose check of the way back had to be made softer
	resolve bool
}

// route_ leads everything into the tunnel but what is excluded, and the questions to DNS too.
func route_(o *tunOptions, _ device, l *logger) (io.Closer, error) {
	i, err := net.InterfaceByName(o.InterfaceName)
	if err != nil {
		return nil, err
	}
	forget()
	r := &routesOf{name: o.InterfaceName}
	fail := func(what string, err error) (io.Closer, error) {
		_ = r.Close()
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	four, six := families(o.prefixes)
	for _, x := range []struct {
		all netip.Prefix
		own bool
	}{{netip.PrefixFrom(netip.IPv4Unspecified(), 0), len(four) > 0}, {netip.PrefixFrom(netip.IPv6Unspecified(), 0), len(six) > 0}} {
		is6 := x.all.Addr().Is6()
		if !x.own && !(is6 && o.StrictRoute) { // without IPv6 in the tunnel it would go past it
			continue
		}
		soft := func(what string, err error) (stop bool) { // IPv6 may be switched off in the system
			if err != nil && is6 {
				l.warn("IPv6, ", what, ": ", err)
			}
			return err != nil
		}
		for _, p := range except(x.all, o.exclude) {
			if err := addRoute(p, tableAll, i.Index); soft("the route "+p.String(), err) {
				if !is6 {
					return fail("the route "+p.String(), err)
				}
				break
			}
		}
		if err := addRoute(x.all, tableDNS, i.Index); soft("the route of DNS", err) && !is6 {
			return fail("the route of DNS", err)
		}
		for _, rule := range ourRules() {
			err := netlink(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, ruleMessage(is6, rule.table, rule.number, rule.about))
			if rule.number == ruleDNS && errors.Is(err, unix.EINVAL) { // a kernel before 4.17
				l.warn("this kernel has no rules about ports: DNS servers of the local network are asked past the tunnel")
				err = nil
			}
			if soft("a rule", err) && !is6 {
				return fail("a rule of routes", err)
			}
		}
	}
	r.soften(l)
	if len(four) > 0 {
		r.names(four[0].Addr().Next(), l)
	}
	return r, nil
}

func setting(card, name string) string { return "/proc/sys/net/ipv4/conf/" + card + "/" + name }

func readSetting(card string) int {
	b, _ := os.ReadFile(setting(card, "rp_filter"))
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// soften: a strict check of the way back (rp_filter = 1) would throw away the answers of servers: by the rules above, the way back to
// them leads into the tunnel. 2 is the check that looks whether there is any way back at all.
func (r *routesOf) soften(l *logger) {
	c := &cards{}
	main := c.main()
	if main == nil {
		return
	}
	i, err := net.InterfaceByIndex(int(main.card))
	if err != nil || max(readSetting("all"), readSetting(i.Name)) != 1 {
		return
	}
	if err := os.WriteFile(setting(i.Name, "rp_filter"), []byte("2"), 0); err != nil {
		l.warn("the strict check of the way back is on for ", i.Name, ", and it cannot be changed: ", err)
		return
	}
	r.strict = i.Name + "=" + strconv.Itoa(readSetting(i.Name))
}

// resolvedRule comes with the package of UniConnect: who sits at the computer may tell systemd-resolved whom to ask.
const resolvedRule = "/usr/share/polkit-1/rules.d/49-uniconnect.rules"

// names: systemd-resolved asks the servers of every card through that very card, past any routes. It has to be told whom to ask.
func (r *routesOf) names(server netip.Addr, l *logger) {
	if _, err := os.Stat("/run/systemd/resolve/resolv.conf"); err != nil {
		return
	}
	if _, err := os.Stat(resolvedRule); err != nil && os.Geteuid() != 0 { // it would ask for a password every time
		l.warn("systemd-resolved can be told to use the DNS of the tunnel only by root: names may be asked past the tunnel")
		return
	}
	for _, args := range [][]string{{"dns", r.name, server.String()}, {"domain", r.name, "~."}, {"default-route", r.name, "yes"}, {"flush-caches"}} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := exec.CommandContext(ctx, "resolvectl", args...).CombinedOutput()
		cancel()
		if err != nil {
			l.warn("resolvectl ", args[0], ": ", strings.TrimSpace(string(out)), " ", err)
			return
		}
	}
	r.resolve = true
}

// Close removes the rules. The routes and what systemd-resolved knows belong to the interface and go with it.
func (r *routesOf) Close() error {
	r.once.Do(func() {
		forget()
		if name, _, ok := strings.Cut(r.strict, "="); ok {
			_ = os.WriteFile(setting(name, "rp_filter"), []byte("1"), 0)
		}
		if r.resolve {
			_ = exec.Command("resolvectl", "revert", r.name).Run()
			_ = exec.Command("resolvectl", "flush-caches").Run()
		}
	})
	return nil
}
