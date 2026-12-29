// trybuild tries a finished file of the core, the way a program that ships it does: one process is the server, another one the
// client with a local proxy and a TUN; a page opens through both, the config changes on the fly, and the end leaves nothing
// behind. It needs an administrator and is meant for machines made for tests: only 198.51.100.0/24 goes into the TUN.
//
//	go run ./internal/trybuild -core out/uniconnect-core.exe -version 2.0.0
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

type obj = map[string]any

const (
	page     = "through the core"
	device   = "uctest0"
	password = "AAAAAAAAAAAAAAAAAAAAAA=="
)

func main() {
	core := flag.String("core", "", "the file")
	version := flag.String("version", "", "what it has to say about itself")
	flag.Parse()
	path, err := filepath.Abs(*core)
	if err == nil {
		err = try(path, *version)
	}
	if err != nil {
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
}

func try(core, version string) error {
	dir, err := os.MkdirTemp("", "trybuild")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	out, err := exec.Command(core, "version").CombinedOutput()
	fmt.Print(string(out))
	if err != nil || !strings.HasPrefix(string(out), "uniconnect-core "+version+" ") {
		return fmt.Errorf("version: %v", err)
	}
	if out, err = exec.Command(core, "protocols").Output(); err != nil {
		return fmt.Errorf("protocols: %w", err)
	}
	var protocols []struct{ Type string }
	if err := json.Unmarshal(out, &protocols); err != nil {
		return fmt.Errorf("protocols: %w", err)
	}
	fmt.Printf("OK protocols: %d\n", len(protocols))
	for _, want := range []string{"reload", "balance", "unblock", "xray", "clash", "dnstt"} { // what UniConnect asks for
		if !slices.ContainsFunc(protocols, func(p struct{ Type string }) bool { return p.Type == want }) {
			return fmt.Errorf("protocols: no %q", want)
		}
	}
	if runtime.GOOS == "windows" { // the library of Chrome is inside of the file
		naive := write(dir, "naive.json", obj{"outbounds": []any{obj{"type": "naive", "tag": "n", "server": "127.0.0.1", "server_port": 443, "username": "u", "password": "p",
			"tls": obj{"enabled": true, "server_name": "example.com"}}}})
		if out, err := exec.Command(core, "engines", "-c", naive, "--old-engines").CombinedOutput(); err != nil {
			return fmt.Errorf("the old NaiveProxy: %w: %s", err, out)
		}
		fmt.Println("OK the library of the old NaiveProxy loads")
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	go func() {
		_ = http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, page) }))
	}()
	port := freePort()
	server, err := start(core, write(dir, "server.json", obj{
		"inbounds":  []any{obj{"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": port, "method": "2022-blake3-aes-128-gcm", "password": password}},
		"outbounds": []any{obj{"type": "direct", "tag": "direct"}},
		"route":     obj{"rules": []any{obj{"action": "route-options", "override_address": "127.0.0.1", "override_port": l.Addr().(*net.TCPAddr).Port}}, "final": "direct"},
	}))
	if err != nil {
		return err
	}
	defer server.kill()
	if err := server.ready(port); err != nil {
		return fmt.Errorf("the server: %w\n%s", err, server.log())
	}
	for _, old := range []bool{false, true} {
		if err := client(core, dir, port, old); err != nil {
			return fmt.Errorf("old engines %v: %w\nthe server:\n%s", old, err, server.log())
		}
	}
	return server.stop()
}

func client(core, dir string, port int, old bool) error {
	in := freePort()
	config := func(rules ...any) obj {
		return obj{
			"log": obj{"level": "info"},
			"inbounds": []any{
				obj{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": in},
				obj{"type": "tun", "tag": "tun", "interface_name": device, "mtu": 1500, "address": []string{"172.31.250.1/30"}, "auto_route": true, "stack": "mixed", "route_address": []string{"198.51.100.0/24"}},
			},
			"outbounds": []any{obj{"type": "shadowsocks", "tag": "srv", "server": "127.0.0.1", "server_port": port, "method": "2022-blake3-aes-128-gcm", "password": password}, obj{"type": "direct", "tag": "direct"}},
			"route":     obj{"rules": rules, "final": "srv"},
		}
	}
	first := write(dir, "client.json", config())
	var more []string
	engine := "uniconnect"
	if old {
		more, engine = []string{"--old-engines"}, "sing-box"
	}
	out, err := exec.Command(core, append([]string{"engines", "-c", first}, more...)...).Output()
	var engines []struct{ Tag, Engine string }
	if err == nil {
		err = json.Unmarshal(out, &engines)
	}
	if err != nil || len(engines) != 1 || engines[0].Engine != engine {
		return fmt.Errorf("engines: %v %s", err, out)
	}
	c, err := start(core, first, more...)
	if err != nil {
		return err
	}
	defer c.kill()
	fail := func(what string, err error) error { return fmt.Errorf("%s: %w\nthe client:\n%s", what, err, c.log()) }
	proxy := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", in)}
	if err := opens(proxy, "http://closed.example/", 20*time.Second); err != nil {
		return fail("through the proxy", err)
	}
	if err := opens(nil, "http://198.51.100.7/", 20*time.Second); err != nil {
		return fail("through the TUN", err)
	}
	if !exists(device) {
		return fail("the TUN", errors.New("the page has opened, but there is no such interface"))
	}
	second := write(dir, "client2.json", config(obj{"domain": []string{"closed.example"}, "action": "reject"}))
	if err := c.reload("1", second); err != nil {
		return fail("reload", err)
	}
	if err := opens(proxy, "http://closed.example/", 0); err == nil {
		return fail("reload", errors.New("the new rule does not work"))
	}
	if err := opens(proxy, "http://another.example/", 5*time.Second); err != nil {
		return fail("after the reload, through the proxy", err)
	}
	if err := opens(nil, "http://198.51.100.8/", 5*time.Second); err != nil {
		return fail("after the reload, through the TUN", err)
	}
	if err := c.stop(); err != nil {
		return fail("the end", err)
	}
	for end := time.Now().Add(5 * time.Second); exists(device); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			return fail("the end", errors.New("the TUN is still there"))
		}
	}
	fmt.Printf("OK %s: proxy, TUN, reload, end\n", engine)
	return nil
}

func exists(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

// opens asks for a page until it comes or the time is over; one attempt at least.
func opens(proxy *url.URL, link string, wait time.Duration) error {
	tr := &http.Transport{DisableKeepAlives: true}
	if proxy != nil {
		tr.Proxy = http.ProxyURL(proxy)
	}
	c := &http.Client{Transport: tr, Timeout: 4 * time.Second}
	for end := time.Now().Add(wait); ; time.Sleep(300 * time.Millisecond) {
		resp, err := c.Get(link)
		if err == nil {
			var b []byte
			b, err = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err == nil && string(b) == page {
				return nil
			}
			err = fmt.Errorf("%s, %d bytes, %v", resp.Status, len(b), err)
		}
		if time.Now().After(end) {
			return err
		}
	}
}

// freePort is free for TCP and for UDP: Shadowsocks takes both, and Windows keeps ranges of UDP ports for itself.
func freePort() int {
	for {
		at := fmt.Sprintf("127.0.0.1:%d", 20000+rand.IntN(12000))
		l, err := net.Listen("tcp", at)
		if err != nil {
			continue
		}
		pc, err := net.ListenPacket("udp", at)
		_ = l.Close()
		if err != nil {
			continue
		}
		_ = pc.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
}

func write(dir, name string, config obj) string {
	b, err := json.Marshal(config)
	if err != nil {
		panic(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		panic(err)
	}
	return path
}

// process is a running core with its input, as UniConnect keeps it.
type process struct {
	cmd     *exec.Cmd
	in      io.WriteCloser
	mu      sync.Mutex
	lines   []string
	answers chan string
	done    chan error
}

func start(core, config string, more ...string) (*process, error) {
	p := &process{cmd: exec.Command(core, append([]string{"run", "-c", config, "-D", filepath.Dir(config), "--stop-on-stdin-close"}, more...)...), answers: make(chan string, 10), done: make(chan error, 1)}
	var err error
	if p.in, err = p.cmd.StdinPipe(); err != nil {
		return nil, err
	}
	r, w := io.Pipe()
	p.cmd.Stdout, p.cmd.Stderr = w, w
	if err = p.cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		s := bufio.NewScanner(r)
		for s.Scan() {
			if _, answer, ok := strings.Cut(s.Text(), "@reload "); ok {
				p.answers <- answer
			}
			p.mu.Lock()
			p.lines = append(p.lines, s.Text())
			p.mu.Unlock()
		}
	}()
	go func() { p.done <- p.cmd.Wait(); _ = w.Close() }()
	return p, nil
}

var colors = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func (p *process) log() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return colors.ReplaceAllString(strings.Join(p.lines[max(0, len(p.lines)-10):], "\n"), "")
}

// ready waits until the process listens on the port; it may also end instead.
func (p *process) ready(port int) error {
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err == nil {
			return c.Close()
		}
		select {
		case over := <-p.done:
			p.done <- over
			return fmt.Errorf("it has ended: %v", over)
		default:
		}
		if time.Now().After(end) {
			return err
		}
	}
}

func (p *process) reload(id, config string) error {
	if _, err := fmt.Fprintf(p.in, "reload %s %s\n", id, config); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	select {
	case answer := <-p.answers:
		if answer != id+" ok" {
			return errors.New(answer)
		}
		return nil
	case <-ctx.Done():
		return errors.New("no answer")
	}
}

func (p *process) stop() error {
	_ = p.in.Close()
	select {
	case err := <-p.done:
		p.done <- err
		return err
	case <-time.After(15 * time.Second):
		return errors.New("it does not stop")
	}
}

func (p *process) kill() {
	_ = p.in.Close()
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		_ = p.cmd.Process.Kill()
	}
}
