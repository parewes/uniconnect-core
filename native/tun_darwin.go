package native

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"golang.org/x/sys/unix"
)

// tunDevice is an interface of macOS without hardware (net/if_utun.h). It is gone when it is closed, and its routes with it.
// The system gives it a name itself: utun and a number.
type tunDevice struct {
	file *os.File
	name string
	buf  []byte

	mu  sync.Mutex
	out []byte
}

const (
	mostInterfaceName = 120 // it is not used
	mostMTU           = 65535

	utunHead      = 4 // the family of the packet
	utunControl   = "com.apple.net.utun_control"
	systemControl = 2 // SYSPROTO_CONTROL
	utunName      = 2 // UTUN_OPT_IFNAME
)

func openTUN(o *tunOptions, _ string, l *logger) (device, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("the rights of root are needed")
	}
	if os.Getuid() != 0 { // the file belongs to root and is started by a user (chmod u+s): the programs that we call look at the user
		if err := unix.Setuid(0); err != nil {
			return nil, err
		}
	}
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, systemControl)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	fail := func(what string, err error) (device, error) {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("the interface: %s: %w", what, err)
	}
	info := &unix.CtlInfo{}
	copy(info.Name[:], utunControl)
	if err := unix.IoctlCtlInfo(fd, info); err != nil {
		return fail("utun", err)
	}
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id}); err != nil {
		return fail("it cannot be made", err)
	}
	name, err := unix.GetsockoptString(fd, systemControl, utunName)
	if err != nil {
		return fail("its name", err)
	}
	t := &tunDevice{name: name, buf: make([]byte, utunHead+mostPacketDarwin)}
	if err := t.setUp(o, l); err != nil {
		return fail(name, err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return fail("reading", err)
	}
	t.file = os.NewFile(uintptr(fd), name)
	return t, nil
}

const mostPacketDarwin = 0xffff

func command(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %s (%w)", name, strings.Join(args, " "), strings.TrimSpace(string(out)), err)
	}
	return nil
}

func (t *tunDevice) setUp(o *tunOptions, l *logger) error {
	four, six := families(o.prefixes)
	for _, p := range four {
		a := p.Addr().String() // from itself to itself: there is nobody at the other end
		if err := command("/sbin/ifconfig", t.name, "inet", a+"/"+strconv.Itoa(p.Bits()), a, "alias"); err != nil {
			return err
		}
	}
	for _, p := range six {
		if err := command("/sbin/ifconfig", t.name, "inet6", p.Addr().String(), "prefixlen", strconv.Itoa(p.Bits()), "alias"); err != nil {
			l.warn("no IPv6: ", err)
			o.prefixes = four
		}
	}
	if err := command("/sbin/ifconfig", t.name, "mtu", strconv.Itoa(o.MTU), "up"); err != nil {
		return err
	}
	return nil
}

func (t *tunDevice) offload() bool { return false }
func (t *tunDevice) Close() error  { return t.file.Close() }

func (t *tunDevice) read() ([]byte, error) {
	for {
		n, err := t.file.Read(t.buf)
		if err != nil {
			return nil, err
		}
		if n > utunHead {
			return t.buf[utunHead:n], nil
		}
	}
}

func (t *tunDevice) write(parts [][]byte, _ stack.GSO, _ int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.out = append(t.out[:0], 0, 0, 0, 0)
	for _, p := range parts {
		t.out = append(t.out, p...)
	}
	if len(t.out) == utunHead {
		return nil
	}
	kind := uint32(unix.AF_INET)
	if t.out[utunHead]>>4 == 6 {
		kind = unix.AF_INET6
	}
	binary.BigEndian.PutUint32(t.out, kind)
	if _, err := t.file.Write(t.out); err != nil && !errors.Is(err, unix.ENOBUFS) && !errors.Is(err, unix.ENOMEM) && !errors.Is(err, unix.EINVAL) {
		return err
	}
	return nil // one packet is lost at most, TCP sends it again
}

// ---------- routes and DNS ----------

type routesOf struct {
	once  sync.Once
	store *exec.Cmd
	stay  io.WriteCloser

	ways              []way
	first, stop, done chan struct{}
}

// route_ leads everything into the tunnel but what is excluded, and the questions to DNS too. The routes go with the interface. The
// DNS server is written into the store of the system as a temporary value of a process that ends when this one does: after a
// crash nothing is left.
func route_(o *tunOptions, d device, l *logger) (io.Closer, error) {
	t, r := d.(*tunDevice), &routesOf{first: make(chan struct{}), stop: make(chan struct{}), done: make(chan struct{})}
	first := r.first
	go r.keepWays(l)
	<-first // before the routes of the tunnel: from then on it is needed
	fail := func(err error) (io.Closer, error) {
		_ = r.Close()
		return nil, err
	}
	four, six := families(o.prefixes)
	halves := func(all string) (out []netip.Prefix) { // a default route is there already
		for _, half := range strings.Fields(all) {
			out = append(out, except(netip.MustParsePrefix(half), o.exclude)...)
		}
		return
	}
	if len(four) > 0 {
		for _, p := range halves("0.0.0.0/1 128.0.0.0/1") {
			if err := command("/sbin/route", "-n", "add", "-inet", "-net", p.String(), "-interface", t.name); err != nil {
				return fail(err)
			}
		}
	}
	if len(six) == 0 && o.StrictRoute { // without IPv6 in the tunnel it would go past it
		if err := command("/sbin/ifconfig", t.name, "inet6", tunnelNetworks[1].Addr().Next().String(), "prefixlen", "126", "alias"); err != nil {
			l.warn("IPv6 may go past the tunnel: ", err)
		} else {
			six = tunnelNetworks[1:]
		}
	}
	if len(six) > 0 {
		for _, p := range halves("::/1 8000::/1") {
			if err := command("/sbin/route", "-n", "add", "-inet6", "-net", p.String(), "-interface", t.name); err != nil {
				l.warn("IPv6: ", err)
				break
			}
		}
	}
	if len(four) > 0 {
		server := four[0].Addr().Next() // its network may be one of those that are left out of the tunnel
		if err := command("/sbin/route", "-n", "add", "-inet", "-host", server.String(), "-interface", t.name); err != nil {
			return fail(err)
		}
		if err := r.names(server); err != nil {
			l.warn("the DNS server of the system stays as it is: ", err)
		}
	}
	return r, nil
}

const dnsKey = "State:/Network/Service/app.uniconnect.tunnel/DNS"

func (r *routesOf) names(server netip.Addr) (err error) {
	r.store = exec.Command("/usr/sbin/scutil")
	if r.stay, err = r.store.StdinPipe(); err != nil {
		return err
	}
	if err = r.store.Start(); err != nil {
		return err
	}
	// an empty domain is the end of every name: this server is asked for all of them
	_, err = io.WriteString(r.stay, "open\nd.init\nd.add ServerAddresses * "+server.String()+"\nd.add SupplementalMatchDomains * \"\"\nd.add SearchOrder # 1\nadd "+dnsKey+" temporary\n")
	flushNames()
	return err
}

func flushNames() {
	_ = command("/usr/bin/dscacheutil", "-flushcache")
	_ = command("/usr/bin/killall", "-HUP", "mDNSResponder")
}

func (r *routesOf) Close() error {
	r.once.Do(func() {
		close(r.stop)
		<-r.done
		if r.stay == nil {
			return
		}
		_, _ = io.WriteString(r.stay, "remove "+dnsKey+"\nquit\n")
		_ = r.stay.Close()
		done := make(chan struct{})
		go func() { _ = r.store.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = r.store.Process.Kill()
		}
		flushNames()
	})
	return nil
}
