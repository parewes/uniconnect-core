package unicore

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni/adaptive"
)

// The whole core with the driver and with a TUN, and the real Discord, which nobody blocks here. So the core first finds
// that it needs no tricks; then a strategy is written into its memory, and everything has to open as before.
func TestAdaptiveWindows(t *testing.T) {
	if os.Getenv("UNICONNECT_OUTSIDE") == "" {
		t.Skip("only on a machine made for tests")
	}
	in, dir := freePort(t), t.TempDir()
	state, logFile := filepath.Join(dir, "adaptive.json"), filepath.Join(dir, "core.log")
	defer func() {
		if b, _ := os.ReadFile(logFile); t.Failed() {
			t.Logf("the log of the core:\n%s", b[max(0, len(b)-5000):])
		}
	}()
	list, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip4", "discord.com")
	if err != nil {
		t.Skip("there is no internet: ", err)
	}
	config := func(tun bool) []byte {
		inbounds := []any{obj{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": in}}
		if tun { // only for the addresses of the test: the machine has other things to do
			var routes []string
			for _, a := range list {
				routes = append(routes, a.Unmap().String()+"/32")
			}
			inbounds = append(inbounds, obj{"type": "tun", "tag": "tun", "address": []string{"172.19.0.1/30"}, "auto_route": true, "route_address": routes, "stack": "gvisor"})
		}
		return mustJSON(t, obj{"version": 3, "log": obj{"level": "info", "output": logFile}, "inbounds": inbounds, "default": "direct",
			"services": []any{obj{"id": "discord", "route": "direct"}},
			"adaptive": obj{"services": []string{"discord"}, "driver": os.Getenv("WINDIVERT_DIR"), "state": state}})
	}
	start := func(tun bool) *Instance {
		inst, err := New(Options{Config: config(tun), Memory: MemoryOptions{Keep: true}})
		if err != nil {
			t.Fatal(err)
		}
		if err := inst.Start(); err != nil {
			t.Fatal(err)
		}
		return inst
	}
	found := func(inst *Instance) adaptive.Status {
		t.Helper()
		for end := time.Now().Add(100 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			s := inst.Adaptive()
			if !s.On {
				t.Fatalf("it is off: %s", s.Problem)
			}
			if x := s.Services[0]; !x.Searching && !x.At.IsZero() {
				return x
			}
			if time.Now().After(end) {
				t.Fatal("it takes too long")
			}
		}
	}

	inst := start(false)
	first := found(inst)
	_ = inst.Close()
	for part, r := range first.Parts {
		t.Logf("REAL windows core, %s: %s", part, r)
	}
	if first.Parts[adaptive.Web].State != adaptive.StateFree {
		t.Fatalf("Discord is not blocked here, but: %s", first.Parts[adaptive.Web])
	}
	b, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.Replace(b, []byte(`"strategy": ""`), []byte(`"strategy": "fake-old"`), -1)
	if err := os.WriteFile(state, b, 0o600); err != nil {
		t.Fatal(err)
	}

	inst = start(true)
	defer func() { _ = inst.Close() }()
	again := found(inst)
	if r := again.Parts[adaptive.Web]; r.Strategy != "fake-old" || !r.Known {
		t.Fatalf("with a TUN the network is another one, or nothing opens: %s", r)
	}
	get := func(how string, tr *http.Transport) {
		t.Helper()
		was := inst.Adaptive().Services[0].Treated
		tr.DisableKeepAlives = true
		resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get("https://discord.com/")
		if err != nil {
			t.Errorf("%s: %v", how, err)
			return
		}
		_ = resp.Body.Close()
		n := inst.Adaptive().Services[0].Treated - was
		t.Logf("REAL windows core, %s: status %d, connections changed: %d", how, resp.StatusCode, n)
		if n == 0 {
			t.Errorf("%s: the connection was not changed", how)
		}
	}
	get("through the proxy", &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", in)})})
	get("through the TUN", &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", list[0].Unmap().String()+":443")
	}})
}
