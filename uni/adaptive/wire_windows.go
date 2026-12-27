package adaptive

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows lets nobody change packets but a driver signed by Microsoft or by a certificate it trusts. This is the only thing
// taken ready-made: WinDivert 2.2.2 by basil00 (LGPL-3 or GPL-2). Both files are checked before they are used:
// the sums are those of WinDivert-2.2.2-A.zip from https://github.com/basil00/WinDivert/releases.
var driverFiles = map[string]string{
	"WinDivert.dll":   "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2",
	"WinDivert64.sys": "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
}

// address is WINDIVERT_ADDRESS.
type address struct {
	timestamp int64
	bits      uint32
	reserved  uint32
	data      [64]byte
}

const (
	bitIPChecksum  = 1 << 21
	bitTCPChecksum = 1 << 22
	bitUDPChecksum = 1 << 23

	shutdownRecv = 1
	priority     = 100
)

type divert struct {
	handle              uintptr
	recv, send, closing *windows.Proc
	shutdown            *windows.Proc
	end                 chan struct{} // nothing is left to read
	ended, once         sync.Once
}

func checkDriver(dir string) error {
	if runtime.GOARCH != "amd64" {
		return errors.New("adaptive: there is a driver only for Windows x64")
	}
	for name, want := range driverFiles {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("adaptive: the driver is not here: %w", err)
		}
		if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != want {
			return fmt.Errorf("adaptive: %s is not the one from WinDivert-2.2.2-A of its author, it is not loaded", name)
		}
	}
	return nil
}

// filter lets through to us only what may be the beginning of a connection: everything else does not leave the kernel.
func (o WireOptions) filter() string {
	f := "outbound and !impostor and (" +
		"(tcp.PayloadLength > 0 and (tcp.DstPort == 443 or tcp.DstPort == 80 or tcp.DstPort == 8443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096))" +
		" or (udp.DstPort == 443 and udp.PayloadLength >= 1200 and udp.Payload[0] >= 0xC0)" +
		" or (udp.DstPort >= 1024 and (udp.PayloadLength == 74 or udp.PayloadLength >= 20 and udp.Payload32[1] == 0x2112A442)))"
	if !o.Loopback {
		f += " and !loopback"
	}
	for _, i := range o.Skip {
		f += fmt.Sprintf(" and ifIdx != %d", i)
	}
	return f
}

// OpenWire needs the rights of an administrator.
func OpenWire(o WireOptions) (Wire, error) {
	dir, err := filepath.Abs(o.Driver)
	if err != nil {
		return nil, err
	}
	if err := checkDriver(dir); err != nil {
		return nil, err
	}
	p := o.Priority
	if p == 0 {
		p = priority
	}
	return openDivert(dir, o.filter(), p, 0)
}

func openDivert(dir, filter string, priority int16, flags uint64) (*divert, error) {
	dll, err := windows.LoadDLL(filepath.Join(dir, "WinDivert.dll")) // by the full path: not whatever lies nearby
	if err != nil {
		return nil, fmt.Errorf("adaptive: %w", err)
	}
	d := &divert{end: make(chan struct{})}
	for name, to := range map[string]**windows.Proc{"WinDivertRecv": &d.recv, "WinDivertSend": &d.send, "WinDivertShutdown": &d.shutdown, "WinDivertClose": &d.closing} {
		if *to, err = dll.FindProc(name); err != nil {
			return nil, fmt.Errorf("adaptive: %w", err)
		}
	}
	open, err := dll.FindProc("WinDivertOpen")
	if err != nil {
		return nil, fmt.Errorf("adaptive: %w", err)
	}
	f, err := windows.BytePtrFromString(filter)
	if err != nil {
		return nil, err
	}
	h, _, err := open.Call(uintptr(unsafe.Pointer(f)), 0, uintptr(priority), uintptr(flags))
	runtime.KeepAlive(f)
	if h == ^uintptr(0) {
		switch {
		case errors.Is(err, windows.ERROR_ACCESS_DENIED):
			return nil, errors.New("adaptive: the rights of an administrator are needed")
		case errors.Is(err, windows.ERROR_INVALID_PARAMETER):
			return nil, errors.New("adaptive: the driver does not understand the filter")
		}
		return nil, fmt.Errorf("adaptive: the driver does not start: %w", err)
	}
	d.handle = h
	return d, nil
}

func (d *divert) Read(b []byte) (int, any, error) {
	a := &address{}
	var n uint32
	for {
		ok, _, err := d.recv.Call(d.handle, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(a)))
		if ok != 0 {
			return int(n), a, nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			d.ended.Do(func() { close(d.end) })
			return 0, nil, errClosed
		}
	}
}

func (d *divert) inject(b []byte, a *address) error {
	if ok, _, err := d.send.Call(d.handle, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0, uintptr(unsafe.Pointer(a))); ok == 0 {
		return err
	}
	return nil
}

func (d *divert) Pass(b []byte, tag any, _ bool) error { return d.inject(b, tag.(*address)) }

func (d *divert) Replace(out [][]byte, tag any) error {
	a := *tag.(*address)
	a.bits |= bitIPChecksum | bitTCPChecksum | bitUDPChecksum // they are right, nothing has to be calculated
	for _, b := range out {
		if err := d.inject(b, &a); err != nil {
			return err
		}
	}
	return nil
}

func (d *divert) Close() error {
	d.once.Do(func() {
		_, _, _ = d.shutdown.Call(d.handle, shutdownRecv)
		select { // what has been caught already goes on its way
		case <-d.end:
		case <-time.After(time.Second):
		}
		_, _, _ = d.closing.Call(d.handle)
	})
	return nil
}

func (a *address) interfaceIndex() uint32 { return binary.LittleEndian.Uint32(a.data[:]) }

// DriverHere says whether the files of the driver are in the folder and are the right ones.
func DriverHere(dir string) error { return checkDriver(strings.TrimSpace(dir)) }
