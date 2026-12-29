//go:build !(with_naive_outbound && with_purego && windows && amd64)

package unicore

import "github.com/sagernet/sing-box/option"

// Without the embedded library cronet-go looks for libcronet next to the executable itself
// (or sing-box reports that naive is not included in this build).
func prepareNaive(option.Options) error { return nil }
