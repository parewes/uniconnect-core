package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/parewes/uniconnect-core/v2/native"
	"github.com/parewes/uniconnect-core/v2/uni"
)

// probe is the check of "unblock": the config has the same server several times, each with another way to cut the beginning of a
// connection. Every one gets a small request (has the handshake passed, how long did it take) and a longer download (does a
// big answer get through). There must be no tunnel in the config.
type probeResult struct {
	Tag   string `json:"tag"`
	OK    bool   `json:"ok"`
	Ms    int64  `json:"ms"`
	Big   bool   `json:"big"`
	Bytes int64  `json:"bytes"`
	Kbps  int64  `json:"kbps"`
	Error string `json:"error,omitempty"`
}

func probe(core *native.Core, a arguments) []probeResult {
	tags := strings.Split(a.tags, ",")
	results := make([]probeResult, len(tags))
	room := make(chan struct{}, max(1, a.parallel))
	var wg sync.WaitGroup
	for i, tag := range tags {
		way, err := core.Dialer(tag)
		if err != nil {
			results[i] = probeResult{Tag: tag, Error: err.Error()}
			continue
		}
		wg.Go(func() {
			room <- struct{}{}
			defer func() { <-room }()
			results[i] = probeOne(tag, way, a)
		})
	}
	wg.Wait()
	return results
}

func probeOne(tag string, way uni.Dialer, a arguments) probeResult {
	r := probeResult{Tag: tag}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSHandshakeTimeout: a.timeout,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			to, err := uni.ParseTarget(addr)
			if err != nil {
				return nil, err
			}
			return way.DialTCP(ctx, to)
		}}}
	get := func(url string, limit int64) (int64, int, error) {
		ctx, cancel := context.WithTimeout(context.Background(), a.timeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return 0, 0, err
		}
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
	begin := time.Now()
	_, code, err := get(a.url, 64<<10)
	r.Ms = time.Since(begin).Milliseconds()
	if err != nil {
		r.Error = short(err)
		return r
	}
	if r.OK = code > 0 && code < 500; !r.OK {
		r.Error = fmt.Sprintf("HTTP %d", code)
		return r
	}
	if a.big == "" {
		return r
	}
	const want = 256 << 10
	begin = time.Now()
	n, _, err := get(a.big, want)
	r.Bytes = n
	if d := time.Since(begin).Seconds(); d > 0 {
		r.Kbps = int64(float64(n) * 8 / 1000 / d)
	}
	if r.Big = n >= want; !r.Big && err != nil {
		r.Error = "big: " + short(err)
	}
	return r
}

func short(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i > 0 && len(s) > 160 {
		s = s[i+2:]
	}
	return s
}
