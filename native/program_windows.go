package native

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	findsPrograms = true
	alwaysFinds   = true // every connection here is of a program of this computer
)

var (
	iphlpapi    = windows.NewLazySystemDLL("iphlpapi.dll")
	procTCP     = iphlpapi.NewProc("GetExtendedTcpTable")
	procUDP     = iphlpapi.NewProc("GetExtendedUdpTable")
	socketTable = sync.Pool{New: func() any { b := make([]byte, 64<<10); return &b }}
)

const (
	tcpAll = 5 // TCP_TABLE_OWNER_PID_ALL
	udpPID = 1 // UDP_TABLE_OWNER_PID
)

// rows calls look for every row of a table of sockets until it says that it has found what it wanted.
func rows(proc *windows.LazyProc, family, class uint32, size int, look func(row []byte) bool) bool {
	p := socketTable.Get().(*[]byte)
	defer socketTable.Put(p)
	for range 5 {
		n := uint32(len(*p))
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&(*p)[0])), uintptr(unsafe.Pointer(&n)), 0, uintptr(family), uintptr(class), 0)
		if windows.Errno(r) == windows.ERROR_INSUFFICIENT_BUFFER {
			*p = make([]byte, n+n/4)
			continue
		}
		if r != 0 {
			return false
		}
		b := *p
		for i, at := 0, 4; i < int(binary.LittleEndian.Uint32(b)) && at+size <= len(b); i, at = i+1, at+size {
			if look(b[at : at+size]) {
				return true
			}
		}
		return false
	}
	return false
}

func portAt(b []byte) uint16 { return binary.BigEndian.Uint16(b) }

// pidOf finds the socket: from is its own address.
func pidOf(network string, from netip.AddrPort) (pid uint32) {
	a := from.Addr().Unmap()
	six := func(b []byte) netip.Addr { return netip.AddrFrom16([16]byte(b[:16])).Unmap() }
	u32 := binary.LittleEndian.Uint32
	fits := func(x netip.Addr) bool { return x == a }
	loose := func(x netip.Addr) bool { return x == a || x.IsUnspecified() }
	if network == "tcp" {
		if a.Is4() && rows(procTCP, windows.AF_INET, tcpAll, 24, func(b []byte) bool { // state, local, port, remote, port, pid
			if portAt(b[8:]) == from.Port() && fits(netip.AddrFrom4([4]byte(b[4:8]))) {
				pid = u32(b[20:])
			}
			return pid != 0
		}) {
			return
		}
		rows(procTCP, windows.AF_INET6, tcpAll, 56, func(b []byte) bool { // local, scope, port, remote, scope, port, state, pid
			if portAt(b[20:]) == from.Port() && fits(six(b)) {
				pid = u32(b[52:])
			}
			return pid != 0
		})
		return
	}
	// a socket of UDP is usually open for all addresses; one that is open for just this one is a better answer
	var wide uint32
	see := func(x netip.Addr, port uint16, owner uint32) bool {
		if port != from.Port() || !loose(x) {
			return false
		}
		if x.IsUnspecified() {
			if wide == 0 {
				wide = owner
			}
			return false
		}
		pid = owner
		return true
	}
	if a.Is4() && rows(procUDP, windows.AF_INET, udpPID, 12, func(b []byte) bool { return see(netip.AddrFrom4([4]byte(b[:4])), portAt(b[4:]), u32(b[8:])) }) {
		return
	}
	if wide == 0 { // a socket for both kinds of addresses
		rows(procUDP, windows.AF_INET6, udpPID, 28, func(b []byte) bool { return see(six(b), portAt(b[20:]), u32(b[24:])) })
	}
	if pid == 0 {
		pid = wide
	}
	return
}

type knownProgram struct {
	path string
	at   time.Time
}

// A number of a process is given to another one some time after its end.
const programFor = 5 * time.Second

var programs struct {
	sync.Mutex
	list map[uint32]knownProgram
}

func pathOf(pid uint32) string {
	if pid == 0 {
		return ""
	}
	if pid == 4 {
		return "System"
	}
	now := time.Now()
	programs.Lock()
	if x, ok := programs.list[pid]; ok && now.Sub(x.at) < programFor {
		programs.Unlock()
		return x.path
	}
	programs.Unlock()
	path := ""
	if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid); err == nil {
		b := make([]uint16, windows.MAX_LONG_PATH)
		n := uint32(len(b))
		if windows.QueryFullProcessImageName(h, 0, &b[0], &n) == nil {
			path = longPath(windows.UTF16ToString(b[:n]))
		}
		_ = windows.CloseHandle(h)
	}
	programs.Lock()
	defer programs.Unlock()
	if programs.list == nil || len(programs.list) > 1000 {
		programs.list = map[uint32]knownProgram{}
	}
	programs.list[pid] = knownProgram{path, now}
	return path
}

// programOf says whose the socket from is.
func (c *Core) programOf(network string, from, _ netip.AddrPort) (string, uint32) {
	if !from.IsValid() {
		return "", 0
	}
	pid := pidOf(network, from)
	return pathOf(pid), pid
}

// longPath turns C:\PROGRA~1\GAME.EXE into C:\Program Files\game.exe: Windows gives the path of a program the way the program
// was started, and old launchers use the short names.
func longPath(p string) string {
	if !strings.Contains(p, "~") {
		return p
	}
	from, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(from, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) { // there is no such file: it stays as it is
		return p
	}
	return windows.UTF16ToString(buf[:n])
}
