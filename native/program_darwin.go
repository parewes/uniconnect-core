package native

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	findsPrograms = true
	alwaysFinds   = false
)

// The list of open connections that netstat reads (net.inet.tcp.pcblist_n): a head, and for every one of them the blocks xinpcb_n,
// xsocket_n and others one after another. The blocks have got longer in macOS 13.
const (
	pcbHead    = 24
	pcbLong    = 408
	pcbShort   = 384 // before macOS 13
	pcbTCP     = 208 // xtcpcb_n
	pcbPort    = 18  // the port of this end
	pcbKind    = 44  // 1: IPv4, 2: IPv6
	pcbAddress = 64  // 16 bytes; IPv4 is the last 4 of them
	pcbSocket  = 104 // xsocket_n
	pcbPID     = 68  // in xsocket_n
)

var pcbSize = sync.OnceValue(func() int {
	release, err := unix.Sysctl("kern.osrelease")
	major, _, _ := strings.Cut(release, ".")
	if n, e := strconv.Atoi(major); err == nil && e == nil && n < 22 {
		return pcbShort
	}
	return pcbLong
})

// programOf says whose the socket from is.
func (c *Core) programOf(network string, from, _ netip.AddrPort) (string, uint32) {
	if !from.IsValid() {
		return "", 0
	}
	size, name := pcbSize(), "net.inet.udp.pcblist_n"
	if network == "tcp" {
		size, name = size+pcbTCP, "net.inet.tcp.pcblist_n"
	}
	list, err := unix.SysctlRaw(name)
	if err != nil {
		return "", 0
	}
	pid := pidOf(list, size, network, from)
	if pid == 0 {
		return "", 0
	}
	return pathOf(pid), pid
}

func pidOf(list []byte, size int, network string, from netip.AddrPort) (wide uint32) {
	want := from.Addr().Unmap()
	for i := pcbHead; i+size <= len(list); i += size {
		b := list[i : i+size]
		if binary.BigEndian.Uint16(b[pcbPort:]) != from.Port() {
			continue
		}
		var at netip.Addr
		switch kind := b[pcbKind]; {
		case kind&1 != 0:
			at = netip.AddrFrom4([4]byte(b[pcbAddress+12:]))
		case kind&2 != 0:
			at = netip.AddrFrom16([16]byte(b[pcbAddress:])).Unmap()
		default:
			continue
		}
		pid := binary.NativeEndian.Uint32(b[pcbSocket+pcbPID:])
		if at == want {
			return pid
		}
		if network == "udp" && at.IsUnspecified() && wide == 0 { // it is open at all addresses
			wide = pid
		}
	}
	return
}

func pathOf(pid uint32) string {
	const info, path = 2, 11 // PROC_INFO_CALL_PIDINFO, PROC_PIDPATHINFO
	b := make([]byte, 4096)
	if _, _, e := syscall.Syscall6(syscall.SYS_PROC_INFO, info, uintptr(pid), path, 0, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b))); e != 0 {
		return ""
	}
	if n := bytes.IndexByte(b, 0); n >= 0 {
		b = b[:n]
	}
	return string(b)
}

// longPath: a folder may be a link to another one, as /var is to /private/var. The system knows a program by the real path.
func longPath(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	return p
}
