package vless

// XTLS Vision, by RPRX. The algorithm follows proxy/proxy.go of Xray-core v26.12.22 (MPL-2.0), including the tracking of
// TLS records across writes, and vless/vision.go of sing-vmess (GPL-3.0).
//
// The first packets of the inner TLS handshake are padded, because their lengths give a proxy away. When both sides see
// that the inner connection is TLS 1.3, they drop the outer encryption: the data is encrypted already.

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni/tlsx"
	"github.com/parewes/uniconnect-core/v2/uni/wire"
)

const (
	padContinue = 0
	padEnd      = 1
	padDirect   = 2

	blockSize   = 8192 // Xray reads into buffers of this size; a padded block must fit into one
	blockHeader = 21   // user id (only in the first block) and 5 bytes
)

var (
	appData           = []byte{0x17, 0x03, 0x03}
	supportedVersions = []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04} // the extension that says "TLS 1.3" in a ServerHello
)

// watcher looks at the first packets of both directions to find out what the inner connection is.
type watcher struct {
	mu     sync.Mutex
	left   int // packets to look at
	tls    bool
	tls12  bool // a ServerHello of TLS 1.2 or newer has been seen
	direct bool // TLS 1.3 with a cipher that allows to drop the outer encryption
	hello  int  // bytes of the ServerHello still to come
	cipher uint16
}

func (w *watcher) see(b []byte) (tls, tls12, direct bool, left int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.left > 0 && len(b) > 0 {
		w.look(b)
	}
	return w.tls, w.tls12, w.direct, w.left
}

func (w *watcher) look(b []byte) {
	w.left--
	if len(b) > 6 && b[0] == 0x16 && b[1] == 0x03 {
		switch {
		case b[2] == 0x03 && b[5] == 2: // ServerHello
			w.tls, w.tls12 = true, true
			w.hello = int(binary.BigEndian.Uint16(b[3:])) + 5
			if len(b) >= 79 && w.hello >= 79 {
				if at := 43 + int(b[43]) + 1; len(b) >= at+2 {
					w.cipher = binary.BigEndian.Uint16(b[at:])
				}
			}
		case b[5] == 1, b[2] == 0x03: // ClientHello, or another handshake message
			w.tls = true
		}
	}
	if w.hello > 0 {
		n := min(w.hello, len(b))
		w.hello -= n
		if bytes.Contains(b[:n], supportedVersions) {
			w.direct = w.cipher >= 0x1301 && w.cipher <= 0x1304 // all of TLS 1.3 but AES_128_CCM_8
			w.left = 0
		} else if w.hello == 0 { // TLS 1.2
			w.left = 0
		}
	}
}

type visionConn struct {
	net.Conn // VLESS inside the outer TLS
	raw      net.Conn
	rest     func() []byte
	id       [16]byte
	w        watcher

	// reader
	buf      []byte
	pending  []byte
	padded   bool // blocks are still expected
	begun    bool // the first block has been seen
	command  byte
	header   [5]byte
	headerN  int
	content  int
	padding  int
	rawReads bool

	// writer
	mu        sync.Mutex
	pad       bool
	idSent    bool
	rawWrites bool
	recLeft   int // bytes of the current inner TLS record still to come, -1: unknown
	recType   byte
}

func newVision(c, tls net.Conn, id [16]byte) (net.Conn, error) {
	raw, rest, err := tlsx.Unwrap(tls)
	if err != nil {
		return nil, err
	}
	return &visionConn{Conn: c, raw: raw, rest: rest, id: id, w: watcher{left: 8}, padded: true, pad: true}, nil
}

func (c *visionConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if len(c.pending) > 0 {
			n := copy(p, c.pending)
			if c.pending = c.pending[n:]; len(c.pending) == 0 {
				c.pending = nil
				if !c.padded {
					c.buf = nil
				}
			}
			return n, nil
		}
		if c.rawReads {
			return c.raw.Read(p)
		}
		if !c.padded {
			n, err := c.Conn.Read(p)
			c.w.see(p[:n])
			return n, err
		}
		if c.buf == nil {
			c.buf = make([]byte, blockSize)
		}
		n, err := c.Conn.Read(c.buf)
		if n == 0 {
			if err != nil {
				return 0, err
			}
			continue
		}
		c.pending = c.unpad(c.buf[:n])
		if c.rawReads {
			c.pending = append(bytes.Clone(c.pending), c.rest()...)
		}
		c.w.see(c.pending)
	}
}

// unpad takes the padding out of b, in place.
func (c *visionConn) unpad(b []byte) []byte {
	if !c.begun {
		c.begun = true
		if len(b) < blockHeader || [16]byte(b[:16]) != c.id { // the server does not pad
			c.padded = false
			return b
		}
		b = b[16:]
	}
	out := b[:0]
	for len(b) > 0 {
		switch {
		case c.content > 0:
			n := min(c.content, len(b))
			out, b = append(out, b[:n]...), b[n:]
			c.content -= n
		case c.padding > 0:
			n := min(c.padding, len(b))
			b = b[n:]
			c.padding -= n
		default:
			n := copy(c.header[c.headerN:], b)
			b = b[n:]
			if c.headerN += n; c.headerN < len(c.header) {
				return out
			}
			c.headerN = 0
			c.command = c.header[0]
			c.content = int(binary.BigEndian.Uint16(c.header[1:]))
			c.padding = int(binary.BigEndian.Uint16(c.header[3:]))
		}
		if c.headerN == 0 && c.content == 0 && c.padding == 0 && c.command != padContinue { // that was the last block
			c.padded = false
			c.rawReads = c.command == padDirect
			return append(out, b...)
		}
	}
	return out
}

func (c *visionConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rawWrites {
		return c.raw.Write(p)
	}
	tls, tls12, direct, left := c.w.see(p)
	if !c.pad {
		return c.Conn.Write(p)
	}
	total := len(p)
	var end int
	end, c.recLeft, c.recType = recordEnd(p, max(c.recLeft, 0), c.recType)
	var rest []byte // goes after the last block, without padding
	last := tls && end > 0
	if last {
		p, rest = p[:end], p[end:]
	}
	var out []byte
	for len(p) > 0 {
		n := cut(p)
		chunk := p[:n]
		p = p[n:]
		command := byte(padContinue)
		switch {
		case last && len(p) == 0 && direct:
			command = padDirect
		case last && len(p) == 0:
			command = padEnd
		case !last && !tls12 && left <= 1: // not TLS: enough
			command, rest, p = padEnd, p, nil
		}
		out = c.block(out, chunk, command, tls)
		c.pad = command == padContinue
		if command == padDirect {
			c.rawWrites = true
		}
	}
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	if len(rest) > 0 {
		to := c.Conn
		if c.rawWrites {
			time.Sleep(5 * time.Millisecond) // the server must not get the raw bytes in one read with the last TLS record
			to = c.raw
		}
		if _, err := to.Write(rest); err != nil {
			return total - len(rest), err
		}
	}
	return total, nil
}

func (c *visionConn) block(out, content []byte, command byte, long bool) []byte {
	padding := rand.IntN(256)
	if long && len(content) < 900 {
		padding = 900 + rand.IntN(500) - len(content)
	}
	padding = max(0, min(padding, blockSize-blockHeader-len(content)))
	if !c.idSent {
		out = append(out, c.id[:]...)
		c.idSent = true
	}
	out = append(out, command)
	out = binary.BigEndian.AppendUint16(out, uint16(len(content)))
	out = binary.BigEndian.AppendUint16(out, uint16(padding))
	return append(append(out, content...), make([]byte, padding)...)
}

// cut says how much of p goes into one block, if possible up to the beginning of a TLS record.
func cut(p []byte) int {
	const most = blockSize - blockHeader
	if len(p) < most {
		return len(p)
	}
	if i := bytes.LastIndex(p[:most], appData); i >= blockHeader {
		return i
	}
	return blockSize / 2
}

// recordEnd walks b as TLS records; the first skip bytes finish a record of type typ from an earlier write. It returns
// the end of the last complete application data record (0 if there is none or if a handshake record is in b), how much
// of the last record is still to come (-1: these are not records) and its type.
func recordEnd(b []byte, skip int, typ byte) (end, left int, last byte) {
	i := skip
	handshake := skip > 0 && typ == 0x16
	if skip > 0 && typ == 0x17 && i <= len(b) {
		end = skip
	}
	for i+5 <= len(b) {
		typ = b[i]
		if typ < 0x14 || typ > 0x17 || b[i+1] != 0x03 {
			return 0, -1, 0
		}
		handshake = handshake || typ == 0x16
		next := i + 5 + int(binary.BigEndian.Uint16(b[i+3:]))
		if typ == 0x17 && next <= len(b) {
			end = next
		}
		i = next
	}
	if handshake {
		end = 0
	}
	if i < len(b) {
		return end, -1, 0
	}
	return end, i - len(b), typ
}

func (c *visionConn) Close() error { return c.raw.Close() }

func (c *visionConn) CloseWrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rawWrites {
		return wire.CloseWrite(c.raw)
	}
	return wire.CloseWrite(c.Conn)
}
