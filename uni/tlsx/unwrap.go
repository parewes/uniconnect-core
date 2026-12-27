package tlsx

import (
	"bytes"
	"errors"
	"io"
	"net"
	"reflect"
	"unsafe"
)

// Unwrap gives access to the connection under TLS, for protocols that stop encrypting twice in the middle of a stream
// (XTLS Vision). rest returns what the TLS layer has already read from it: first the decrypted data that nobody has
// asked for yet, then the raw bytes after it. After rest the TLS layer must not be read any more.
//
// Neither crypto/tls nor uTLS has an API for this, so the two buffers are found by name. If a new version of Go renames
// them, Unwrap returns an error and does not guess.
func Unwrap(c net.Conn) (raw net.Conn, rest func() []byte, err error) {
	var state any
	switch t := c.(type) {
	case stdConn:
		raw, state = t.NetConn(), t.Conn
	case uConn:
		raw, state = t.NetConn(), t.UConn.Conn
	default:
		return nil, nil, errors.New("not a TLS connection of this engine")
	}
	v := reflect.ValueOf(state).Elem()
	input, rawInput := v.FieldByName("input"), v.FieldByName("rawInput")
	if !input.IsValid() || input.Type() != reflect.TypeFor[bytes.Reader]() ||
		!rawInput.IsValid() || rawInput.Type() != reflect.TypeFor[bytes.Buffer]() {
		return nil, nil, errors.New("this version of the TLS library is not supported by Vision")
	}
	in, buf := (*bytes.Reader)(unsafe.Pointer(input.UnsafeAddr())), (*bytes.Buffer)(unsafe.Pointer(rawInput.UnsafeAddr()))
	return raw, func() []byte {
		out, _ := io.ReadAll(in)
		return append(out, buf.Next(buf.Len())...)
	}, nil
}
