// gencronet copies libcronet for one platform from the Go module cache and compresses it,
// so that the core can embed NaiveProxy support without shipping a second file.
//
//	go run ./internal/gencronet -goos windows -goarch amd64 -out unicore/libcronet_windows_amd64.dll.gz
package main

import (
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

func main() {
	goos := flag.String("goos", "windows", "target OS")
	goarch := flag.String("goarch", "amd64", "target architecture")
	out := flag.String("out", "", "output .gz file")
	flag.Parse()
	if *out == "" {
		fail(fmt.Errorf("-out is required"))
	}
	mod := "github.com/sagernet/cronet-go/lib/" + *goos + "_" + *goarch
	cmd := exec.Command("go", "mod", "download", "-json", mod)
	cmd.Stderr = os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		fail(fmt.Errorf("go mod download %s: %w", mod, err))
	}
	var info struct{ Dir string }
	if err := json.Unmarshal(raw, &info); err != nil || info.Dir == "" {
		fail(fmt.Errorf("no module dir for %s", mod))
	}
	name := map[string]string{"windows": "libcronet.dll", "darwin": "libcronet.dylib"}[*goos]
	if name == "" {
		name = "libcronet.so"
	}
	in, err := os.Open(filepath.Join(info.Dir, name))
	if err != nil {
		fail(err)
	}
	defer in.Close()
	f, err := os.Create(*out)
	if err != nil {
		fail(err)
	}
	zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	if _, err := io.Copy(zw, in); err != nil {
		fail(err)
	}
	if err := zw.Close(); err != nil {
		fail(err)
	}
	if err := f.Close(); err != nil {
		fail(err)
	}
	st, _ := os.Stat(*out)
	fmt.Printf("%s -> %s (%d bytes)\n", name, *out, st.Size())
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "gencronet:", err)
	os.Exit(1)
}
