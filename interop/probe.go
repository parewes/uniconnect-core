package main

import (
	"context"
	stdjson "encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"

	"github.com/parewes/uniconnect-core/v2/interop/unicore"
	M "github.com/sagernet/sing/common/metadata"
)

// probe: the "check unblock" self-test. The config holds the same server several times, each outbound
// with its own unblock profile; every tagged outbound gets a small request (did the handshake pass,
// how long it took) and a larger download (does a big answer get through, the "16 KB freeze").
// Output is JSON on stdout. It must run without TUN/inbounds.
type probeArgs struct {
	tags     []string
	url      string
	big      string
	timeout  time.Duration
	parallel int
}

type probeResult struct {
	Tag   string `json:"tag"`
	OK    bool   `json:"ok"`
	Ms    int64  `json:"ms"`
	Big   bool   `json:"big"`
	Bytes int64  `json:"bytes"`
	Kbps  int64  `json:"kbps"`
	Error string `json:"error,omitempty"`
}

func probeOne(ob adapter.Outbound, a probeArgs) probeResult {
	r := probeResult{Tag: ob.Tag()}
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return ob.DialContext(ctx, network, M.ParseSocksaddr(addr))
		},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: a.timeout,
	}}
	get := func(url string, limit int64) (int64, int, error) {
		ctx, cancel := context.WithTimeout(context.Background(), a.timeout)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := client.Do(req)
		if err != nil {
			return 0, 0, err
		}
		defer resp.Body.Close()
		n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, limit))
		if err != nil && n < limit {
			return n, resp.StatusCode, err
		}
		return n, resp.StatusCode, nil
	}
	t0 := time.Now()
	_, code, err := get(a.url, 64<<10)
	r.Ms = time.Since(t0).Milliseconds()
	if err != nil {
		r.Error = shortErr(err)
		return r
	}
	r.OK = code > 0 && code < 500
	if !r.OK {
		r.Error = fmt.Sprintf("HTTP %d", code)
		return r
	}
	if a.big == "" {
		return r
	}
	const want = 256 << 10
	t1 := time.Now()
	n, _, err := get(a.big, want)
	r.Bytes = n
	if d := time.Since(t1).Seconds(); d > 0 {
		r.Kbps = int64(float64(n) * 8 / 1000 / d)
	}
	r.Big = n >= want
	if !r.Big && err != nil {
		r.Error = "big: " + shortErr(err)
	}
	return r
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i > 0 && len(s) > 160 {
		s = s[i+2:]
	}
	return s
}

func runProbe(instance *unicore.Instance, a probeArgs) {
	if a.timeout <= 0 {
		a.timeout = 8 * time.Second
	}
	if a.parallel <= 0 {
		a.parallel = 3
	}
	results := make([]probeResult, len(a.tags))
	sem := make(chan struct{}, a.parallel)
	var wg sync.WaitGroup
	for i, tag := range a.tags {
		ob, ok := instance.Outbound(tag)
		if !ok {
			results[i] = probeResult{Tag: tag, Error: "no such outbound"}
			continue
		}
		wg.Add(1)
		go func(i int, ob adapter.Outbound) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = probeOne(ob, a)
		}(i, ob)
	}
	wg.Wait()
	_ = stdjson.NewEncoder(os.Stdout).Encode(results)
}
