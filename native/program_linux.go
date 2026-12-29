package native

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	findsPrograms = true
	// A router does not see which program of which computer has opened a connection: it is nobody's here.
	alwaysFinds = false
)

// socketNumber finds the socket that is open at the address from in the tables of the kernel; "": it is not on this machine.
func socketNumber(network string, from netip.AddrPort) (number string) {
	a := from.Addr().Unmap()
	names := []string{network, network + "6"}
	if a.Is6() {
		names = names[1:]
	}
	for _, name := range names {
		f, err := os.Open("/proc/net/" + name)
		if err != nil {
			continue
		}
		wide := ""
		for s := bufio.NewScanner(f); s.Scan(); {
			x := strings.Fields(s.Text()) // number, its address, the other one, state, queues, timers, retransmits, user, timeout, inode
			if len(x) < 10 {
				continue
			}
			host, port, _ := strings.Cut(x[1], ":")
			if n, err := strconv.ParseUint(port, 16, 16); err != nil || uint16(n) != from.Port() || x[9] == "0" {
				continue
			}
			b, err := hex.DecodeString(host)
			if err != nil {
				continue
			}
			for i := 0; i+4 <= len(b); i += 4 { // words in the order of the processor
				binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(b[i:]))
			}
			at, _ := netip.AddrFromSlice(b)
			if at = at.Unmap(); at == a {
				number = x[9]
				break
			} else if network == "udp" && at.IsUnspecified() && wide == "" {
				wide = x[9]
			}
		}
		_ = f.Close()
		if number == "" {
			number = wide
		}
		if number != "" {
			return
		}
	}
	return
}

// Whose sockets have been looked for lately: looking through all of the processes takes milliseconds.
var recent struct {
	sync.Mutex
	pids []uint32
}

func holds(pid uint32, link string) bool {
	dir := "/proc/" + strconv.Itoa(int(pid)) + "/fd"
	d, err := os.Open(dir)
	if err != nil { // it has ended, or it is of another user
		return false
	}
	defer d.Close()
	for {
		names, err := d.Readdirnames(256)
		for _, n := range names {
			if to, err := os.Readlink(dir + "/" + n); err == nil && to == link {
				return true
			}
		}
		if err != nil {
			return false
		}
	}
}

// programOf says whose the socket from is.
func (c *Core) programOf(network string, from, _ netip.AddrPort) (string, uint32) {
	if !from.IsValid() {
		return "", 0
	}
	number := socketNumber(network, from)
	if number == "" {
		return "", 0
	}
	link := "socket:[" + number + "]"
	recent.Lock()
	first := slices.Clone(recent.pids)
	recent.Unlock()
	found := uint32(0)
	for _, pid := range first {
		if holds(pid, link) {
			found = pid
			break
		}
	}
	if found == 0 {
		list, _ := os.ReadDir("/proc")
		for _, e := range list {
			pid, err := strconv.ParseUint(e.Name(), 10, 32)
			if err == nil && !slices.Contains(first, uint32(pid)) && holds(uint32(pid), link) {
				found = uint32(pid)
				break
			}
		}
	}
	if found == 0 {
		return "", 0
	}
	recent.Lock()
	recent.pids = slices.DeleteFunc(recent.pids, func(p uint32) bool { return p == found })
	recent.pids = append([]uint32{found}, recent.pids[:min(len(recent.pids), 7)]...)
	recent.Unlock()
	path, _ := os.Readlink("/proc/" + strconv.Itoa(int(found)) + "/exe")
	return strings.TrimSuffix(path, " (deleted)"), found
}

// longPath: only Windows has two names for a file.
func longPath(p string) string { return p }
