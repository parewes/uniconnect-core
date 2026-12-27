// Package nettest makes a small network inside of one Linux machine for tests: this machine — a router — a site. It needs
// root and is used only on machines made for tests.
package nettest

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"testing"

	"github.com/florianl/go-nfqueue/v2"
	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	"golang.org/x/sys/unix"
)

const (
	router = "ucrouter"
	site   = "ucsite"
	// Queue is where the router puts the packets that go to the site.
	Queue = 5400
)

// Addresses of the site: they do not belong to local networks.
var (
	Four = netip.MustParseAddr("203.0.113.6")
	Six  = netip.MustParseAddr("2001:db8:2::2")
)

func run(t *testing.T, line ...string) {
	t.Helper()
	if out, err := exec.Command(line[0], line[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v: %s", line, err, out)
	}
}

func ip(t *testing.T, ns string, args ...string) {
	t.Helper()
	line := []string{"ip"}
	if ns != "" {
		line = append(line, "-n", ns)
	}
	run(t, append(line, args...)...)
}

// New makes the network; it is gone after the test.
func New(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Fatal("root is needed")
	}
	clean := func() {
		_ = exec.Command("ip", "netns", "del", router).Run()
		_ = exec.Command("ip", "netns", "del", site).Run()
		_ = exec.Command("ip", "link", "del", "uc0").Run()
	}
	clean()
	t.Cleanup(clean)
	ip(t, "", "link", "set", "lo", "up")
	for _, ns := range []string{router, site} {
		ip(t, "", "netns", "add", ns)
		ip(t, ns, "link", "set", "lo", "up")
	}
	ip(t, "", "link", "add", "uc0", "type", "veth", "peer", "name", "uc1", "netns", router)
	ip(t, router, "link", "add", "uc2", "type", "veth", "peer", "name", "uc3", "netns", site)
	for _, x := range [][3]string{{"", "uc0", "203.0.113.1/30"}, {router, "uc1", "203.0.113.2/30"}, {router, "uc2", "203.0.113.5/30"}, {site, "uc3", "203.0.113.6/30"}} {
		ip(t, x[0], "addr", "add", x[2], "dev", x[1])
	}
	for _, x := range [][3]string{{"", "uc0", "2001:db8:1::1/64"}, {router, "uc1", "2001:db8:1::2/64"}, {router, "uc2", "2001:db8:2::1/64"}, {site, "uc3", "2001:db8:2::2/64"}} {
		ip(t, x[0], "addr", "add", x[2], "dev", x[1], "nodad")
	}
	for _, x := range [][2]string{{"", "uc0"}, {router, "uc1"}, {router, "uc2"}, {site, "uc3"}} {
		ip(t, x[0], "link", "set", x[1], "up")
	}
	run(t, "ip", "netns", "exec", router, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
	ip(t, "", "route", "add", "default", "via", "203.0.113.2") // only in a network of its own, see "unshare -n" in the workflow
	ip(t, "", "-6", "route", "add", "default", "via", "2001:db8:1::2")
	ip(t, site, "route", "add", "default", "via", "203.0.113.5")
	ip(t, site, "-6", "route", "add", "default", "via", "2001:db8:2::1")
}

func open(name string) (int, error) {
	return unix.Open("/var/run/netns/"+name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
}

// Inside runs f where the site is. Sockets opened by f itself stay there.
func Inside(f func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	here, err := unix.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(here)
	there, err := open(site)
	if err != nil {
		return err
	}
	defer unix.Close(there)
	if err = unix.Setns(there, unix.CLONE_NEWNET); err != nil {
		return err
	}
	defer func() {
		if err := unix.Setns(here, unix.CLONE_NEWNET); err != nil {
			panic(err) // this thread must not go on in the other network
		}
	}()
	return f()
}

// Router puts everything that goes to the site into the queue Queue and returns the network of the router.
func Router() (ns int, err error) {
	if ns, err = open(router); err != nil {
		return 0, err
	}
	c, err := nftables.New(nftables.WithNetNSFd(ns))
	if err != nil {
		return 0, err
	}
	t := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "router"})
	chain := c.AddChain(&nftables.Chain{Name: "forward", Table: t, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter})
	c.AddRule(&nftables.Rule{Table: t, Chain: chain, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: append([]byte("uc2"), make([]byte, 13)...)},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(443)},
		&expr.Queue{Num: Queue, Flag: expr.QueueFlagBypass}}})
	return ns, c.Flush()
}

// Block makes the router drop every connection in which a packet to the site contains the text.
func Block(t *testing.T, text string) {
	t.Helper()
	ns, err := Router()
	if err != nil {
		t.Fatal(err)
	}
	q, err := nfqueue.Open(&nfqueue.Config{NfQueue: Queue, NetNS: ns, MaxPacketLen: 0xffff, MaxQueueLen: 4096, Copymode: nfqueue.NfQnlCopyPacket, AfFamily: unix.AF_UNSPEC})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = q.Close(); _ = unix.Close(ns) })
	blocked := map[string]bool{}
	if err := q.RegisterWithErrorFunc(ctx, func(a nfqueue.Attribute) int {
		verdict := nfqueue.NfAccept
		if a.Payload != nil && len(*a.Payload) > 24 && (*a.Payload)[0] == 0x45 { // IPv4: protocol, addresses, ports
			b := *a.Payload
			key := string(b[9:10]) + string(b[12:24])
			if blocked[key] = blocked[key] || bytes.Contains(b, []byte(text)); blocked[key] {
				verdict = nfqueue.NfDrop
			}
		}
		_ = q.SetVerdict(*a.PacketID, verdict)
		return 0
	}, func(error) int {
		if ctx.Err() != nil {
			return 1
		}
		return 0
	}); err != nil {
		t.Fatal(err)
	}
}
