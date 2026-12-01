//go:build with_naive_outbound && with_purego && windows && amd64

package unicore

import (
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/sagernet/cronet-go"
	cronetlib "github.com/sagernet/cronet-go/lib/windows_amd64"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// NaiveProxy needs Chromium's network stack (libcronet.dll, ~10 MB). It is embedded compressed and
// unpacked only when a config really has a "naive" outbound, so other users pay nothing for it:
// no extra file next to the exe and no memory (the DLL is loaded on first use).
//
// libcronet.dll.gz is produced by `go generate ./unicore` (see gencronet).
//
//go:generate go run ../internal/gencronet -goos windows -goarch amd64 -out libcronet_windows_amd64.dll.gz
//go:embed libcronet_windows_amd64.dll.gz
var cronetGz string // string, not []byte: read-only section, no commit charge on Windows

var (
	naiveOnce sync.Once
	naiveErr  error
)

func prepareNaive(options option.Options) error {
	if !usesNaive(options) {
		return nil
	}
	naiveOnce.Do(func() { naiveErr = loadCronet() })
	return naiveErr
}

func usesNaive(options option.Options) bool {
	for _, o := range options.Outbounds {
		if o.Type == C.TypeNaive {
			return true
		}
	}
	return false
}

func loadCronet() error {
	// a libcronet.dll next to the exe wins (lets users update it without a new core)
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "libcronet.dll")
		if _, err := os.Stat(p); err == nil {
			return cronet.LoadLibrary(p)
		}
	}
	p, err := unpackCronet()
	if err != nil {
		return fmt.Errorf("naive: unpack libcronet.dll: %w", err)
	}
	return cronet.LoadLibrary(p)
}

func unpackCronet() (string, error) {
	zr, err := gzip.NewReader(strings.NewReader(cronetGz))
	if err != nil {
		return "", err
	}
	data, err := io.ReadAll(zr)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "uniconnect-core", "cronet-"+cronetlib.Version+"-"+hex.EncodeToString(sum[:4]))
	p := filepath.Join(dir, "libcronet.dll")
	if old, err := os.ReadFile(p); err == nil && sha256.Sum256(old) == sum {
		return p, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, "libcronet-*.tmp")
	if err != nil {
		return "", err
	}
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp.Name())
		if werr != nil {
			return "", werr
		}
		return "", cerr
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		_ = os.Remove(tmp.Name())
		// another core may have the old file loaded; it is the same content anyway
		if _, statErr := os.Stat(p); statErr == nil {
			return p, nil
		}
		return "", err
	}
	return p, nil
}
