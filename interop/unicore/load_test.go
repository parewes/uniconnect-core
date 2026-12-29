//go:build load

package unicore

// What the finished programs cost: how fast they start, how much memory and processor time they take, how many bits they move.
// Every core is a process of its own and gets the same config and the same servers (sing-box), so the numbers can be
// compared with one another, not with those of another machine.
//
//	LOAD="name=/path/to/core;other=/path" LOAD_OUT=report.md go test -tags "$(cat BUILD_TAGS),full,load" -run '^TestLoad$' ./unicore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type usage struct {
	memory int64         // bytes that belong to the process alone
	cpu    time.Duration // of all threads
}

type loadResult struct {
	start              time.Duration
	idle, after, crowd int64
	idleCPU            time.Duration // in ten seconds of nothing
	speed              map[string]float64
	cpu                map[string]float64 // seconds of the processor for a gigabyte
	delay              map[string]time.Duration
	failed             []string
}

var loadWays = []string{"direct", "vless-vision-reality", "shadowsocks", "trojan", "hysteria2", "wireguard"}

func TestLoad(t *testing.T) {
	list := os.Getenv("LOAD")
	if list == "" {
		t.Skip("LOAD names no cores")
	}
	e := newEnv(t)
	port := map[string]int{}
	for _, k := range []string{"reality", "ss", "trojan"} {
		port[k] = freePort(t)
	}
	port["hy2"], port["wg"] = freeUDPPort(t), freeUDPPort(t)
	in := func(typ, tag string, extra obj) obj {
		o := obj{"type": typ, "tag": tag, "listen": "127.0.0.1", "listen_port": port[tag]}
		for k, v := range extra {
			o[k] = v
		}
		return o
	}
	startCore(t, obj{"log": obj{"level": "error"}, "inbounds": []any{
		in("vless", "reality", obj{"users": []any{obj{"uuid": e2eUUID, "flow": "xtls-rprx-vision"}}, "tls": obj{"enabled": true, "server_name": "test.local", "reality": obj{"enabled": true,
			"handshake": obj{"server": "127.0.0.1", "server_port": e.tlsTargetPort}, "private_key": e.realityPriv, "short_id": []string{"ab"}}}}),
		in("shadowsocks", "ss", obj{"method": "2022-blake3-aes-128-gcm", "password": e2eSS128}),
		in("trojan", "trojan", obj{"users": []any{obj{"password": e2ePass}}, "tls": e.serverTLS()}),
		in("hysteria2", "hy2", obj{"users": []any{obj{"password": e2ePass}}, "tls": e.serverTLS("h3")}),
	}, "endpoints": []any{obj{"type": "wireguard", "tag": "wg-srv", "system": false, "address": []string{"10.77.0.1/32"}, "private_key": e.wgSrvPriv,
		"listen_port": port["wg"], "peers": []any{obj{"public_key": e.wgCliPub, "allowed_ips": []string{"10.77.0.2/32"}}}}},
		"outbounds": []any{obj{"type": "direct", "tag": "direct"}}})

	// the site: as many bytes as asked for, and connections that are only open
	block := make([]byte, 256<<10)
	mux := http.NewServeMux()
	mux.HandleFunc("/bytes", func(w http.ResponseWriter, _ *http.Request) {
		for range 4 * 256 { // 256 MiB
			if _, err := w.Write(block); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/204", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/wait", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "open")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	l, err := net.Listen("tcp", listenHost()+":0")
	if err != nil {
		t.Fatal(err)
	}
	site := &http.Server{Handler: mux}
	go func() { _ = site.Serve(l) }()
	t.Cleanup(func() { _ = site.Close() })
	sitePort := l.Addr().(*net.TCPAddr).Port

	results := map[string]*loadResult{}
	var names []string
	for _, item := range strings.Split(list, ";") {
		name, path, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		names = append(names, name)
		inbounds := map[string]int{}
		var ins, rules []any
		for _, w := range loadWays {
			inbounds[w] = freePort(t)
			ins = append(ins, obj{"type": "mixed", "tag": "in-" + w, "listen": "127.0.0.1", "listen_port": inbounds[w]})
			rules = append(rules, obj{"inbound": []string{"in-" + w}, "action": "route", "outbound": w})
		}
		outs := []any{obj{"type": "direct", "tag": "direct"},
			obj{"type": "vless", "tag": "vless-vision-reality", "server": "127.0.0.1", "server_port": port["reality"], "uuid": e2eUUID, "flow": "xtls-rprx-vision",
				"tls": obj{"enabled": true, "server_name": "test.local", "utls": obj{"enabled": true, "fingerprint": "chrome"}, "reality": obj{"enabled": true, "public_key": e.realityPub, "short_id": "ab"}}},
			obj{"type": "shadowsocks", "tag": "shadowsocks", "server": "127.0.0.1", "server_port": port["ss"], "method": "2022-blake3-aes-128-gcm", "password": e2eSS128},
			obj{"type": "trojan", "tag": "trojan", "server": "127.0.0.1", "server_port": port["trojan"], "password": e2ePass, "tls": clientTLS()},
			obj{"type": "hysteria2", "tag": "hysteria2", "server": "127.0.0.1", "server_port": port["hy2"], "password": e2ePass, "tls": clientTLS("h3")}}
		ends := []any{obj{"type": "wireguard", "tag": "wireguard", "system": false, "address": []string{"10.77.0.2/32"}, "private_key": e.wgCliPriv,
			"peers": []any{obj{"address": "127.0.0.1", "port": port["wg"], "public_key": e.wgSrvPub, "allowed_ips": []string{"0.0.0.0/0"}}}}}
		config, _ := json.Marshal(obj{"log": obj{"level": "error"}, "inbounds": ins, "outbounds": outs, "endpoints": ends, "route": obj{"rules": rules, "final": "direct"}})
		dir := t.TempDir()
		file := filepath.Join(dir, "config.json")
		_ = os.WriteFile(file, config, 0o600)
		results[name] = loadOne(t, name, path, dir, file, inbounds, func(way string) string {
			host := "127.0.0.1"
			if way == "wireguard" {
				host = e.l3Target("wireguard")
			}
			return fmt.Sprintf("http://%s:%d", host, sitePort)
		})
	}

	var b strings.Builder
	mib := func(n int64) string { return fmt.Sprintf("%.1f", float64(n)/(1<<20)) }
	row := func(title string, f func(*loadResult) string) {
		b.WriteString("| " + title)
		for _, n := range names {
			b.WriteString(" | " + f(results[n]))
		}
		b.WriteString(" |\n")
	}
	fmt.Fprintf(&b, "Машина GitHub Actions, %s/%s, процессоров: %d. Клиент, серверы и сайт на одной машине.\n\n", runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
	b.WriteString("| | " + strings.Join(names, " | ") + " |\n|---|" + strings.Repeat("---|", len(names)) + "\n")
	row("Запуск до открытых портов, мс", func(r *loadResult) string { return fmt.Sprint(r.start.Milliseconds()) })
	row("Память в простое, МиБ", func(r *loadResult) string { return mib(r.idle) })
	row("Процессор в простое за 10 с, мс", func(r *loadResult) string { return fmt.Sprint(r.idleCPU.Milliseconds()) })
	row("Память после загрузки, через 20 с, МиБ", func(r *loadResult) string { return mib(r.after) })
	row("Память с 500 открытыми соединениями VLESS, МиБ", func(r *loadResult) string { return mib(r.crowd) })
	for _, w := range loadWays {
		row(w+": скорость, Мбит/с", func(r *loadResult) string { return fmt.Sprintf("%.0f", r.speed[w]) })
		row(w+": секунд процессора на ГБ", func(r *loadResult) string { return fmt.Sprintf("%.2f", r.cpu[w]) })
		row(w+": новый запрос, медиана, мс", func(r *loadResult) string { return fmt.Sprintf("%.2f", float64(r.delay[w].Microseconds())/1000) })
	}
	for _, n := range names {
		for _, f := range results[n].failed {
			t.Errorf("%s: %s", n, f)
			b.WriteString("\n- " + n + ": не вышло: " + f)
		}
	}
	t.Log("\n" + b.String())
	if out := os.Getenv("LOAD_OUT"); out != "" {
		if err := os.WriteFile(out, []byte(b.String()), 0o644); err != nil {
			t.Error(err)
		}
	}
}

func loadOne(t *testing.T, name, path, dir, file string, inbounds map[string]int, site func(way string) string) *loadResult {
	t.Helper()
	r := &loadResult{speed: map[string]float64{}, cpu: map[string]float64{}, delay: map[string]time.Duration{}}
	fail := func(format string, a ...any) { r.failed = append(r.failed, fmt.Sprintf(format, a...)) }
	var said bytes.Buffer
	c := exec.Command(path, "run", "-c", file, "-D", dir)
	c.Stdout, c.Stderr = &said, &said
	begun := time.Now()
	if err := c.Start(); err != nil {
		fail("%v", err)
		return r
	}
	defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
	last := fmt.Sprintf("127.0.0.1:%d", inbounds[loadWays[len(loadWays)-1]])
	for {
		if conn, err := net.DialTimeout("tcp", last, 100*time.Millisecond); err == nil {
			_ = conn.Close()
			break
		}
		if time.Since(begun) > 30*time.Second {
			fail("does not start: %.300s", said.String())
			return r
		}
		time.Sleep(2 * time.Millisecond)
	}
	r.start = time.Since(begun)
	now := func() usage {
		u, err := usageOf(c.Process.Pid)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	time.Sleep(5 * time.Second)
	a := now()
	time.Sleep(10 * time.Second)
	b := now()
	r.idle, r.idleCPU = b.memory, b.cpu-a.cpu
	client := func(way string, keep bool) *http.Client {
		u := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", inbounds[way])}
		return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: !keep, MaxIdleConnsPerHost: 600}}
	}
	for _, w := range loadWays {
		h := client(w, false)
		get := func(path string) (int64, error) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, site(w)+path, nil)
			res, err := h.Do(req)
			if err != nil {
				return 0, err
			}
			defer res.Body.Close()
			if res.StatusCode >= 300 {
				return 0, fmt.Errorf("HTTP %d", res.StatusCode)
			}
			return io.Copy(io.Discard, res.Body)
		}
		if _, err := get("/204"); err != nil {
			fail("%s: %v", w, err)
			continue
		}
		before, t0 := now(), time.Now()
		var total int64
		for range 3 {
			n, err := get("/bytes")
			if total += n; err != nil {
				fail("%s: %v", w, err)
				break
			}
		}
		spent := now().cpu - before.cpu
		r.speed[w] = float64(total) * 8 / 1e6 / time.Since(t0).Seconds()
		if total > 0 {
			r.cpu[w] = spent.Seconds() / (float64(total) / 1e9)
		}
		var delays []time.Duration
		for range 200 {
			t0 := time.Now()
			if _, err := get("/204"); err == nil {
				delays = append(delays, time.Since(t0))
			}
		}
		if len(delays) < 190 {
			fail("%s: only %d of 200 requests", w, len(delays))
		}
		if slices.Sort(delays); len(delays) > 0 {
			r.delay[w] = delays[len(delays)/2]
		}
	}
	time.Sleep(20 * time.Second)
	r.after = now().memory
	ctx, cancel := context.WithCancel(t.Context())
	h := client("vless-vision-reality", true)
	var wg sync.WaitGroup
	var mu sync.Mutex
	open := 0
	turn := make(chan struct{}, 40) // Windows refuses more than 200 that knock at once: that would be about the test, not about the core
	for range 500 {
		wg.Add(1)
		go func() {
			turn <- struct{}{}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, site("vless-vision-reality")+"/wait", nil)
			res, err := h.Do(req)
			if err == nil {
				b := make([]byte, 4)
				if _, err = io.ReadFull(res.Body, b); err == nil {
					mu.Lock()
					open++
					mu.Unlock()
				}
			}
			<-turn
			wg.Done()
			<-ctx.Done()
			if res != nil {
				_ = res.Body.Close()
			}
		}()
	}
	wg.Wait()
	time.Sleep(3 * time.Second)
	r.crowd = now().memory
	cancel()
	if open < 500 {
		fail("only %d of 500 connections are open", open)
	}
	return r
}
