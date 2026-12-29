package native

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/parewes/uniconnect-core/v2/internal/wfp"
)

// Windows makes a network card without hardware only for a signed driver. This is Wintun 0.14.1 of WireGuard LLC, the file as
// its authors have signed it: it lies in the program and is written to the disk before it is used. Everything above the
// packets is ours.

const (
	mostInterfaceName = 120
	mostMTU           = 65535

	tunnelType   = "UniConnect" // in the list of devices: "UniConnect Tunnel"
	ringCapacity = 8 << 20
)

type wintun struct {
	create, closing, luid, start, end, event, receive, release, allocate, send *windows.Proc
}

var driver struct {
	once sync.Once
	api  *wintun
	err  error
}

func dataDir(dir string) (string, error) {
	if dir != "" {
		return filepath.Abs(dir)
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "UniConnect"), nil
}

// unpack writes the driver to the disk if it is not there. The file stays open while it is loaded, so that nobody can put
// another one in its place.
func unpack(dir string) (path string, hold *os.File, err error) {
	want := sha256.Sum256(wintunDLL)
	if dir, err = dataDir(dir); err != nil {
		return
	}
	if err = os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	path = filepath.Join(dir, "wintun-"+hex.EncodeToString(want[:4])+".dll")
	right := func() bool {
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return false
		}
		h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			return false
		}
		hold = os.NewFile(uintptr(h), path)
		s := sha256.New()
		if _, err := io.Copy(s, hold); err != nil || [sha256.Size]byte(s.Sum(nil)) != want {
			_ = hold.Close()
			hold = nil
			return false
		}
		return true
	}
	if right() {
		return
	}
	part := fmt.Sprintf("%s.%d.part", path, os.Getpid())
	if err = os.WriteFile(part, wintunDLL, 0o755); err != nil {
		return
	}
	if err = os.Rename(part, path); err != nil {
		_ = os.Remove(part)
		return
	}
	if !right() {
		err = fmt.Errorf("%s has been changed by another program", path)
	}
	return
}

func loadWintun(dir string) (*wintun, error) {
	driver.once.Do(func() {
		path, hold, err := unpack(dir)
		if err != nil {
			driver.err = err
			return
		}
		defer hold.Close()
		h, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
		if err != nil {
			driver.err = fmt.Errorf("%s: %w", filepath.Base(path), err)
			return
		}
		dll := &windows.DLL{Name: path, Handle: h}
		w := &wintun{}
		for name, to := range map[string]**windows.Proc{"WintunCreateAdapter": &w.create, "WintunCloseAdapter": &w.closing, "WintunGetAdapterLUID": &w.luid,
			"WintunStartSession": &w.start, "WintunEndSession": &w.end, "WintunGetReadWaitEvent": &w.event, "WintunReceivePacket": &w.receive,
			"WintunReleaseReceivePacket": &w.release, "WintunAllocateSendPacket": &w.allocate, "WintunSendPacket": &w.send} {
			if *to, err = dll.FindProc(name); err != nil {
				driver.err = err
				return
			}
		}
		driver.api = w
	})
	return driver.api, driver.err
}

// tunDevice is a network card of Wintun. It is gone when it is closed, or when the program ends.
type tunDevice struct {
	w                *wintun
	adapter, session uintptr
	luid             winipcfg.LUID
	arrived, stop    windows.Handle
	buf              []byte

	mu     sync.RWMutex // nobody touches the memory of the session after its end
	closed bool
}

// guidOf makes the same number for the same name: otherwise Windows would take the card for a new network every time.
func guidOf(name string) windows.GUID {
	h := sha256.Sum256([]byte("UniConnect tunnel\x00" + name))
	return *(*windows.GUID)(unsafe.Pointer(&h[0]))
}

func openTUN(o *tunOptions, dir string, l *logger) (device, error) {
	w, err := loadWintun(dir)
	if err != nil {
		return nil, fmt.Errorf("the driver Wintun: %w", err)
	}
	name, err := windows.UTF16PtrFromString(o.InterfaceName)
	if err != nil {
		return nil, err
	}
	kind, _ := windows.UTF16PtrFromString(tunnelType)
	guid := guidOf(o.InterfaceName)
	t := &tunDevice{w: w, buf: make([]byte, mostMTU)}
	for try := range 5 {
		if t.adapter, _, err = w.create.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(kind)), uintptr(unsafe.Pointer(&guid))); t.adapter != 0 {
			break
		}
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, errors.New("the rights of an administrator are needed")
		}
		if try < 4 { // the card of a core that has just ended may still be going away
			time.Sleep(300 * time.Millisecond)
		}
	}
	runtime.KeepAlive(&guid)
	if t.adapter == 0 {
		return nil, fmt.Errorf("the interface %s cannot be made: %w", o.InterfaceName, err)
	}
	fail := func(what string, err error) (device, error) {
		_ = t.Close()
		return nil, fmt.Errorf("%s: %s: %w", o.InterfaceName, what, err)
	}
	_, _, _ = w.luid.Call(t.adapter, uintptr(unsafe.Pointer(&t.luid)))
	if t.session, _, err = w.start.Call(t.adapter, ringCapacity); t.session == 0 {
		return fail("the session does not start", err)
	}
	event, _, _ := w.event.Call(t.session)
	t.arrived = windows.Handle(event)
	if t.stop, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		return fail("event", err)
	}
	if err := t.setUp(o, l); err != nil {
		return fail("it cannot be set up", err)
	}
	return t, nil
}

func families(list []netip.Prefix) (four, six []netip.Prefix) {
	for _, p := range list {
		if p.Addr().Is4() {
			four = append(four, p)
		} else {
			six = append(six, p)
		}
	}
	return
}

// setUp gives the card its addresses and size.
func (t *tunDevice) setUp(o *tunOptions, l *logger) error {
	four, six := families(o.prefixes)
	set := func(family winipcfg.AddressFamily, list []netip.Prefix) error {
		if len(list) == 0 {
			return nil
		}
		row, err := t.luid.IPInterface(family)
		if err != nil {
			return err
		}
		row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		row.DadTransmits, row.ManagedAddressConfigurationSupported, row.OtherStatefulConfigurationSupported = 0, false, false
		row.NLMTU, row.UseAutomaticMetric, row.Metric = uint32(o.MTU), false, 0
		if family == windows.AF_INET {
			row.SitePrefixLength = 0 // Windows gives it with a value that it does not take back
		}
		if err := row.Set(); err != nil {
			return err
		}
		return t.luid.SetIPAddressesForFamily(family, list)
	}
	if err := ready(func() error { return set(windows.AF_INET, four) }); err != nil {
		return err
	}
	if err := ready(func() error { return set(windows.AF_INET6, six) }); err != nil { // IPv6 may be switched off in the system
		l.warn("the interface ", o.InterfaceName, " has no IPv6: ", err)
		o.prefixes = four
	}
	return nil
}

func (t *tunDevice) offload() bool { return false }

func (t *tunDevice) Close() error {
	if t.stop != 0 {
		_ = windows.SetEvent(t.stop)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	if t.session != 0 {
		_, _, _ = t.w.end.Call(t.session)
	}
	if t.adapter != 0 {
		_, _, _ = t.w.closing.Call(t.adapter)
	}
	return nil // the event stays until the program ends: the reader may still be looking at it
}

func (t *tunDevice) take() (n int, wait bool, err error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed {
		return 0, false, os.ErrClosed
	}
	var size uint32
	p, _, e := t.w.receive.Call(t.session, uintptr(unsafe.Pointer(&size)))
	if p != 0 {
		n = copy(t.buf, unsafe.Slice((*byte)(memory(p)), size))
		_, _, _ = t.w.release.Call(t.session, p)
		return n, false, nil
	}
	switch {
	case errors.Is(e, windows.ERROR_NO_MORE_ITEMS):
		return 0, true, nil
	case errors.Is(e, windows.ERROR_HANDLE_EOF):
		return 0, false, os.ErrClosed
	}
	return 0, false, fmt.Errorf("reading: %w", e)
}

func (t *tunDevice) read() ([]byte, error) {
	for {
		n, wait, err := t.take()
		if err != nil {
			return nil, err
		}
		if !wait {
			return t.buf[:n], nil
		}
		if _, err := windows.WaitForMultipleObjects([]windows.Handle{t.stop, t.arrived}, false, windows.INFINITE); err != nil {
			return nil, err
		}
	}
}

func (t *tunDevice) write(parts [][]byte, _ stack.GSO, _ int) error {
	size := 0
	for _, p := range parts {
		size += len(p)
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed {
		return os.ErrClosed
	}
	p, _, e := t.w.allocate.Call(t.session, uintptr(size))
	if p == 0 {
		if errors.Is(e, windows.ERROR_BUFFER_OVERFLOW) { // the ring is full: one packet is lost, TCP sends it again
			return nil
		}
		return e
	}
	out := unsafe.Slice((*byte)(memory(p)), size)
	for _, b := range parts {
		out = out[copy(out, b):]
	}
	_, _, _ = t.w.send.Call(t.session, p)
	return nil
}

// memory of the driver is not of Go: the garbage collector does not know it and does not move it.
func memory(p uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&p)) }

// ---------- routes, DNS, filters ----------

type routesOf struct {
	luid   winipcfg.LUID
	filter *wfp.Hold
	once   sync.Once
}

// route_ leads everything into the tunnel but what is excluded, and the questions to DNS too.
func route_(o *tunOptions, d device, l *logger) (io.Closer, error) {
	t := d.(*tunDevice)
	r := &routesOf{luid: t.luid}
	four, six := families(o.prefixes)
	for _, x := range []struct {
		family winipcfg.AddressFamily
		all    netip.Prefix
		own    []netip.Prefix
	}{{windows.AF_INET, netip.PrefixFrom(netip.IPv4Unspecified(), 0), four}, {windows.AF_INET6, netip.PrefixFrom(netip.IPv6Unspecified(), 0), six}} {
		if len(x.own) == 0 {
			continue
		}
		for _, p := range except(x.all, o.exclude) {
			if err := ready(func() error { return t.luid.AddRoute(p, x.all.Addr(), 0) }); err != nil {
				return nil, fmt.Errorf("the route %s: %w", p, err)
			}
		}
		if err := ready(func() error { return t.luid.SetDNS(x.family, []netip.Addr{x.own[0].Addr().Next()}, nil) }); err != nil {
			return nil, fmt.Errorf("DNS: %w", err)
		}
	}
	if o.StrictRoute {
		self, err := os.Executable()
		if err == nil {
			r.filter, err = wfp.Strict(self, uint64(t.luid), len(six) > 0)
		}
		if err != nil {
			return nil, fmt.Errorf("the filters against leaks: %w", err)
		}
	}
	flushDNS(l)
	return r, nil
}

// ready does something with a card that has just been made: for a moment some parts of Windows do not know it yet.
func ready(do func() error) (err error) {
	for range 50 {
		if err = do(); err == nil || errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			return nil
		}
		if !errors.Is(err, windows.ERROR_NOT_FOUND) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return err
}

// Close removes the filters. The routes and the DNS server belong to the card and go with it.
func (r *routesOf) Close() error {
	r.once.Do(func() {
		if r.filter != nil {
			r.filter.Close()
		}
		_ = r.luid.FlushRoutes(windows.AF_INET)
		_ = r.luid.FlushRoutes(windows.AF_INET6)
		_ = r.luid.FlushDNS(windows.AF_INET)
		_ = r.luid.FlushDNS(windows.AF_INET6)
		flushDNS(nil)
	})
	return nil
}

var procFlushDNS = syscall.NewLazyDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// flushDNS: Windows remembers addresses that it has been told before the tunnel was there.
func flushDNS(l *logger) {
	if procFlushDNS.Find() != nil {
		return
	}
	if ok, _, err := procFlushDNS.Call(); ok == 0 && l != nil {
		l.debug("the DNS cache of Windows is not empty: ", err)
	}
}
