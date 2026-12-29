package native

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"golang.org/x/sys/unix"
)

// tunDevice is an interface of the kernel without a card behind it (linux/if_tun.h). It is gone when it is closed.
type tunDevice struct {
	file *os.File
	raw  syscall.RawConn
	cuts bool // every packet has a head that says how it is to be cut (linux/virtio_net.h)
	buf  []byte
}

const (
	virtioHead   = 10
	virtioSum    = 1 // flag: count the checksum
	virtioTCP4   = 1
	virtioTCP6   = 4
	mostPacket   = 0xffff
	interfaceUp  = unix.IFF_UP | unix.IFF_RUNNING
	whatSystemDo = unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6
)

const (
	mostInterfaceName = 15
	mostMTU           = 65535
)

// route_ is only for Windows, see format.inbound.
func route_(*tunOptions, device, *logger) (io.Closer, error) { return nil, errors.New("auto_route") }

func openTUN(o *tunOptions, _ string, l *logger) (device, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("there is no /dev/net/tun: the package kmod-tun is needed")
	}
	if err != nil {
		return nil, fmt.Errorf("/dev/net/tun: %w", err)
	}
	fail := func(what string, err error) (device, error) {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%s: %s: %w", o.InterfaceName, what, err)
	}
	attach := func(flags uint16) error {
		r, err := unix.NewIfreq(o.InterfaceName)
		if err != nil {
			return err
		}
		r.SetUint16(flags)
		return unix.IoctlIfreq(fd, unix.TUNSETIFF, r)
	}
	t := &tunDevice{cuts: true}
	if err = attach(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR); err == nil {
		if err := unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, whatSystemDo); err != nil {
			return fail("offload", err)
		}
	} else if errors.Is(err, unix.EINVAL) { // an old kernel
		t.cuts = false
		err = attach(unix.IFF_TUN | unix.IFF_NO_PI)
	}
	if err != nil {
		return fail("the interface cannot be made", err)
	}
	if err := setUp(o, l); err != nil {
		return fail("it cannot be set up", err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return fail("reading", err)
	}
	t.file = os.NewFile(uintptr(fd), "/dev/net/tun")
	if t.raw, err = t.file.SyscallConn(); err != nil {
		_ = t.file.Close()
		return nil, err
	}
	t.buf = make([]byte, virtioHead+mostPacket)
	return t, nil
}

// setUp gives the interface its size and addresses and switches it on. The routes to it belong to the firmware.
func setUp(o *tunOptions, l *logger) error {
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	request := func(code uint, set func(*unix.Ifreq) error) error {
		r, err := unix.NewIfreq(o.InterfaceName)
		if err != nil {
			return err
		}
		if err := set(r); err != nil {
			return err
		}
		return unix.IoctlIfreq(s, code, r)
	}
	if err := request(unix.SIOCSIFMTU, func(r *unix.Ifreq) error { r.SetUint32(uint32(o.MTU)); return nil }); err != nil {
		return fmt.Errorf("mtu: %w", err)
	}
	for _, p := range o.prefixes {
		if p.Addr().Is4() {
			if err := request(unix.SIOCSIFADDR, func(r *unix.Ifreq) error { return r.SetInet4Addr(p.Addr().AsSlice()) }); err != nil {
				return fmt.Errorf("address %s: %w", p, err)
			}
			mask := net.CIDRMask(p.Bits(), 32)
			if err := request(unix.SIOCSIFNETMASK, func(r *unix.Ifreq) error { return r.SetInet4Addr(mask) }); err != nil {
				return fmt.Errorf("mask of %s: %w", p, err)
			}
		}
	}
	if err := request(unix.SIOCSIFFLAGS, func(r *unix.Ifreq) error { r.SetUint16(interfaceUp); return nil }); err != nil {
		return fmt.Errorf("switching on: %w", err)
	}
	for _, p := range o.prefixes {
		if p.Addr().Is6() {
			if err := address6(o.InterfaceName, p); err != nil { // IPv6 may be switched off in the system
				l.warn("the interface ", o.InterfaceName, " has no address ", p, ": ", err)
			}
		}
	}
	return nil
}

func address6(name string, p netip.Prefix) error {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	s, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	r := struct { // in6_ifreq of linux/ipv6.h
		address [16]byte
		prefix  uint32
		index   int32
	}{p.Addr().As16(), uint32(p.Bits()), int32(i.Index)}
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(s), unix.SIOCSIFADDR, uintptr(unsafe.Pointer(&r)))
	runtime.KeepAlive(&r)
	if e != 0 {
		return e
	}
	return nil
}

func (t *tunDevice) offload() bool { return t.cuts }
func (t *tunDevice) Close() error  { return t.file.Close() }

func (t *tunDevice) read() ([]byte, error) {
	for {
		n, err := t.file.Read(t.buf)
		if err != nil {
			return nil, err
		}
		if !t.cuts {
			return t.buf[:n], nil
		}
		if n > virtioHead { // the checksum may be missing: the stack does not look at it, see Capabilities
			return t.buf[virtioHead:n], nil
		}
	}
}

func (t *tunDevice) write(parts [][]byte, gso stack.GSO, head int) error {
	if t.cuts {
		var h [virtioHead]byte
		if gso.Type != stack.GSONone {
			size := -head
			for _, p := range parts {
				size += len(p)
			}
			binary.NativeEndian.PutUint16(h[2:], uint16(head))
			if gso.NeedsCsum {
				h[0] = virtioSum
				binary.NativeEndian.PutUint16(h[6:], gso.L3HdrLen)
				binary.NativeEndian.PutUint16(h[8:], gso.CsumOffset)
			}
			if size > int(gso.MSS) {
				h[1] = virtioTCP4
				if gso.Type == stack.GSOTCPv6 {
					h[1] = virtioTCP6
				}
				binary.NativeEndian.PutUint16(h[4:], gso.MSS)
			}
		}
		parts = append([][]byte{h[:]}, parts...)
	}
	var failed error
	err := t.raw.Write(func(fd uintptr) bool {
		_, failed = unix.Writev(int(fd), parts)
		return !errors.Is(failed, unix.EAGAIN)
	})
	if err != nil {
		return err // it is closed
	}
	if failed != nil && !errors.Is(failed, unix.EINVAL) && !errors.Is(failed, unix.ENOBUFS) && !errors.Is(failed, unix.ENOMEM) && !errors.Is(failed, unix.EIO) {
		return failed
	}
	return nil // one packet is lost at most, TCP sends it again
}
