package adaptive

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/florianl/go-nfqueue/v2"
	"github.com/mdlayher/netlink"
	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	"golang.org/x/sys/unix"
)

// On Linux and OpenWrt the kernel hands the packets over through a queue (NFQUEUE), and what we send ourselves goes past it
// by a mark. The rules are in a table of their own, which disappears with the wire. If the program dies, packets pass.
const (
	tableName = "uniconnect_adaptive"
	queueNum  = 5387
	markOurs  = 0x20000000 // sent by us
	markDone  = 0x10000000 // nothing more of this connection is of interest
)

type queue struct {
	q      *nfqueue.Nfqueue
	cancel context.CancelFunc
	ctx    context.Context
	next   chan caught
	four   int
	six    int
	marked uint32 // the mark of the sockets, besides ours
	once   sync.Once
}

type caught struct {
	b    []byte
	id   uint32
	mark uint32
	dev  uint32 // the interface it is about to leave through
}

// OpenWire needs root, or CAP_NET_ADMIN with CAP_NET_RAW.
func OpenWire(o WireOptions) (Wire, error) {
	w := &queue{next: make(chan caught), four: -1, six: -1}
	w.ctx, w.cancel = context.WithCancel(context.Background())
	fail := func(err error) (Wire, error) {
		_ = w.Close()
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return nil, errors.New("adaptive: root is needed")
		}
		return nil, fmt.Errorf("adaptive: %w", err)
	}
	var err error
	if w.four, err = rawSocket(unix.AF_INET); err != nil {
		return fail(err)
	}
	if w.six, err = rawSocket(unix.AF_INET6); err != nil {
		w.six = -1 // no IPv6 on this machine
	}
	if w.q, err = nfqueue.Open(&nfqueue.Config{NfQueue: queueNum, MaxPacketLen: 0xffff, MaxQueueLen: 4096, Copymode: nfqueue.NfQnlCopyPacket,
		AfFamily: unix.AF_UNSPEC, Flags: nfqueue.NfQaCfgFlagFailOpen}); err != nil {
		return fail(err)
	}
	_ = w.q.SetOption(netlink.NoENOBUFS, true)
	if err = w.q.RegisterWithErrorFunc(w.ctx, w.receive, func(error) int {
		if w.ctx.Err() != nil {
			return 1
		}
		return 0
	}); err != nil {
		return fail(err)
	}
	if err = rules(o); err != nil {
		return fail(err)
	}
	return w, nil
}

func rawSocket(family int) (int, error) {
	fd, err := unix.Socket(family, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
	if err != nil {
		return -1, err
	}
	if family == unix.AF_INET6 {
		err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_HDRINCL, 1)
	}
	if err == nil {
		err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, markOurs)
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

var tcpPorts = []uint16{443, 80, 8443, 2053, 2083, 2087, 2096}

func rules(o WireOptions) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	removeRules()
	t := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: tableName})
	chain := c.AddChain(&nftables.Chain{Name: "out", Table: t, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityMangle})
	add := func(parts ...[]expr.Any) {
		var all []expr.Any
		for _, p := range parts {
			all = append(all, p...)
		}
		c.AddRule(&nftables.Rule{Table: t, Chain: chain, Exprs: all})
	}
	num := binaryutil.NativeEndian.PutUint32
	marked := func(load expr.Any, bit uint32) []expr.Any {
		return []expr.Any{load, &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: num(bit), Xor: num(0)}, &expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: num(0)}}
	}
	accept := []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}
	mark, ct := &expr.Meta{Key: expr.MetaKeyMARK, Register: 1}, &expr.Ct{Key: expr.CtKeyMARK, Register: 1}
	add(marked(mark, markOurs), accept)
	add(marked(ct, markDone), accept)
	add(marked(mark, markDone), []expr.Any{ // the packet comes again after we have looked at it: remember that for the connection
		ct, &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: num(^uint32(markDone)), Xor: num(markDone)},
		&expr.Ct{Key: expr.CtKeyMARK, Register: 1, SourceRegister: true},
		mark, &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: num(^uint32(markDone)), Xor: num(0)}, // and the packet is as it was
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1, SourceRegister: true}}, accept)
	if !o.Loopback {
		add([]expr.Any{&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: append([]byte("lo"), make([]byte, 14)...)}}, accept)
	}
	for _, i := range o.Skip {
		add([]expr.Any{&expr.Meta{Key: expr.MetaKeyOIF, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: num(i)}}, accept)
	}
	proto := func(p byte) []expr.Any {
		return []expr.Any{&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{p}}}
	}
	port := func(op expr.CmpOp, n uint16) []expr.Any {
		return []expr.Any{&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, &expr.Cmp{Op: op, Register: 1, Data: binaryutil.BigEndian.PutUint16(n)}}
	}
	longer := func(n uint32) []expr.Any {
		return []expr.Any{&expr.Meta{Key: expr.MetaKeyLEN, Register: 1}, &expr.Byteorder{SourceRegister: 1, DestRegister: 1, Op: expr.ByteorderHton, Len: 4, Size: 4},
			&expr.Cmp{Op: expr.CmpOpGt, Register: 1, Data: binaryutil.BigEndian.PutUint32(n)}}
	}
	ask := []expr.Any{&expr.Queue{Num: queueNum, Flag: expr.QueueFlagBypass}}
	for _, p := range tcpPorts {
		add(proto(protoTCP), port(expr.CmpOpEq, p), longer(60), ask) // longer than an empty one: with data, or with many options
	}
	add(proto(protoUDP), port(expr.CmpOpEq, 443), longer(1200), ask)
	add(proto(protoUDP), port(expr.CmpOpGte, 1024), longer(39), ask)
	return c.Flush()
}

func removeRules() {
	c, err := nftables.New()
	if err != nil {
		return
	}
	c.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: tableName})
	_ = c.Flush() // there may be none
}

func (w *queue) receive(a nfqueue.Attribute) int {
	if a.PacketID == nil {
		return 0
	}
	c := caught{id: *a.PacketID}
	if a.Mark != nil {
		c.mark = *a.Mark
	}
	if a.OutDev != nil {
		c.dev = *a.OutDev
	}
	if a.Payload == nil {
		_ = w.q.SetVerdict(c.id, nfqueue.NfAccept)
		return 0
	}
	c.b = *a.Payload
	select {
	case w.next <- c:
	case <-w.ctx.Done():
		_ = w.q.SetVerdict(c.id, nfqueue.NfAccept)
	}
	return 0
}

func (w *queue) Read(b []byte) (int, any, error) {
	select {
	case c := <-w.next:
		return copy(b, c.b), c, nil
	case <-w.ctx.Done():
		return 0, nil, errClosed
	}
}

func (w *queue) Pass(_ []byte, tag any, done bool) error {
	c := tag.(caught)
	if done {
		return w.q.SetVerdictWithOption(c.id, nfqueue.NfRepeat, nfqueue.WithMark(c.mark|markDone))
	}
	return w.q.SetVerdict(c.id, nfqueue.NfAccept)
}

func (w *queue) Replace(out [][]byte, tag any) error {
	c := tag.(caught)
	err := w.q.SetVerdict(c.id, nfqueue.NfDrop)
	if c.mark != w.marked { // rules about routes may look at it
		for _, fd := range []int{w.four, w.six} {
			if fd >= 0 {
				_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(c.mark|markOurs))
			}
		}
		w.marked = c.mark
	}
	for _, b := range out {
		p, ok := parsePacket(b)
		if !ok {
			continue
		}
		// through the interface of the original: otherwise it could end up in our own TUN
		fd, to, oob := w.four, unix.Sockaddr(nil), []byte(nil)
		if p.v6 {
			fd, to = w.six, &unix.SockaddrInet6{Addr: p.dst().Addr().As16()}
			if c.dev != 0 {
				oob = unix.PktInfo6(&unix.Inet6Pktinfo{Ifindex: c.dev})
			}
		} else {
			to = &unix.SockaddrInet4{Addr: p.dst().Addr().As4()}
			if c.dev != 0 {
				oob = unix.PktInfo4(&unix.Inet4Pktinfo{Ifindex: int32(c.dev)})
			}
		}
		if fd < 0 {
			continue
		}
		if _, e := unix.SendmsgN(fd, b, oob, to, 0); e != nil && err == nil {
			err = e
		}
	}
	return err
}
func (w *queue) Close() error {
	w.once.Do(func() {
		removeRules()
		w.cancel()
		if w.q != nil {
			_ = w.q.Close()
		}
		for _, fd := range []int{w.four, w.six} {
			if fd >= 0 {
				_ = unix.Close(fd)
			}
		}
	})
	return nil
}

// DriverHere: nothing is needed but the kernel.
func DriverHere(string) error { return nil }
