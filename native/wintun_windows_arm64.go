package native

import _ "embed"

// Signed by WireGuard LLC, see native/wintun/README.md.
//
//go:embed wintun/wintun_arm64.dll
var wintunDLL []byte
