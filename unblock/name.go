package unblock

import "encoding/binary"

// name is where the name of the site is in a ClientHello.
type name struct {
	Index, Length int
	ServerName    string
}

// findName looks for the name in the first record of TLS in b; nil: this is not a ClientHello, or it has no name.
func findName(b []byte) *name {
	const recordHead, helloHead, random = 5, 4, 2 + 32
	at := recordHead + helloHead + random
	if len(b) < at+1 || b[0] != 0x16 || b[1] != 3 || b[recordHead] != 1 {
		return nil
	}
	skip := func(size int) bool { // a field with its length, of so many bytes, in front of it
		if len(b) < at+size {
			return false
		}
		n := 0
		for _, x := range b[at : at+size] {
			n = n<<8 | int(x)
		}
		at += size + n
		return at <= len(b)
	}
	if !skip(1) || !skip(2) || !skip(1) || len(b) < at+2 { // session, ciphers, compression
		return nil
	}
	end := min(len(b), at+2+int(binary.BigEndian.Uint16(b[at:])))
	for at += 2; at+4 <= end; {
		kind, size := binary.BigEndian.Uint16(b[at:]), int(binary.BigEndian.Uint16(b[at+2:]))
		at += 4
		if kind != 0 {
			at += size
			continue
		}
		if size < 5 || at+size > end || b[at+2] != 0 { // the length of the list, the kind of the name
			return nil
		}
		n := int(binary.BigEndian.Uint16(b[at+3:]))
		if n == 0 || 5+n > size {
			return nil
		}
		return &name{Index: at + 5, Length: n, ServerName: string(b[at+5 : at+5+n])}
	}
	return nil
}
