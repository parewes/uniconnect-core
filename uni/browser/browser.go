// Package browser makes HTTP requests carry the headers of a current Chrome on Windows.
// The version arithmetic and the "GREASE" brand follow common/utils/browser.go of Xray-core (MPL-2.0).
package browser

import (
	"hash/fnv"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Kind is what the browser would be doing.
type Kind int

const (
	Page Kind = iota
	Fetch
	WebSocket
)

// late says how late this machine updates its browser, 0…1: people do not all have the newest version. It must not
// change between runs, so it comes from the machine; only the version number depends on it.
var late = func() float64 {
	h := fnv.New32a()
	name, _ := os.Hostname()
	_, _ = h.Write([]byte(name + strconv.Itoa(runtime.NumCPU())))
	return float64(h.Sum32()%1000) / 1000
}()

// Version is the major version of Chrome: a new one every two weeks since 153 (8 September 2026).
func Version() int {
	days := int(time.Since(time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC)).Hours()/24) - 7 - int(late*late*42)
	return 153 + max(days, 0)/16 // a router without a clock starts in the past
}

func UserAgent() string {
	return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + strconv.Itoa(Version()) + ".0.0.0 Safari/537.36"
}

func brands(v int) string {
	signs, versions := []string{" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"}, []string{"8", "99", "24"}
	major := strconv.Itoa(v)
	list := []string{
		`"Not` + signs[v%len(signs)] + "A" + signs[(v+1)%len(signs)] + `Brand";v="` + versions[v%len(versions)] + `"`,
		`"Chromium";v="` + major + `"`,
		`"Google Chrome";v="` + major + `"`,
	}
	order := [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}[v%6]
	out := make([]string, 3)
	for i, at := range order {
		out[at] = list[i]
	}
	return strings.Join(out, ", ")
}

// Headers fills h for a request of this kind. Headers from the config are set after it and win.
func Headers(h http.Header, k Kind) {
	h.Set("User-Agent", UserAgent())
	h.Set("Accept-Language", "en-US,en;q=0.9")
	if k == WebSocket {
		h.Set("Pragma", "no-cache")
		h.Set("Cache-Control", "no-cache")
		return
	}
	h["Sec-CH-UA"] = []string{brands(Version())}
	h["Sec-CH-UA-Mobile"] = []string{"?0"}
	h["Sec-CH-UA-Platform"] = []string{`"Windows"`}
	if k == Fetch {
		h.Set("Accept", "*/*")
		h.Set("Sec-Fetch-Site", "same-origin")
		h.Set("Sec-Fetch-Mode", "cors")
		h.Set("Sec-Fetch-Dest", "empty")
		h.Set("Priority", "u=1, i")
		return
	}
	h.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	h.Set("Upgrade-Insecure-Requests", "1")
	h.Set("Sec-Fetch-Site", "none")
	h.Set("Sec-Fetch-Mode", "navigate")
	h.Set("Sec-Fetch-User", "?1")
	h.Set("Sec-Fetch-Dest", "document")
	h.Set("Priority", "u=0, i")
}
