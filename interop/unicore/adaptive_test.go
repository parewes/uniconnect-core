package unicore

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/parewes/uniconnect-core/v2/uni/route"
)

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (r *rig) adaptive3(dns string, x obj) obj {
	cfg := r.config3(dns, "b")
	cfg["services"] = append(cfg["services"].([]any), obj{"id": "discord", "route": "direct"}, obj{"id": "roblox"}, obj{"id": "youtube", "route": "direct"},
		obj{"id": "forum", "match": "domain:forum.example", "route": "direct"})
	cfg["adaptive"] = x
	return cfg
}

func TestFormat3AdaptiveMistakes(t *testing.T) {
	r := newRig(t)
	dns, _ := dnsServer3(t)
	for _, c := range []struct {
		x    obj
		want string // empty: it is right
	}{
		{obj{"services": []string{"discord"}}, ""},
		{obj{"services": []string{}}, ""},
		{obj{"services": []string{"discord", "forum"}, "probes": obj{"forum": []string{"https://forum.example/"}, "control": []string{"https://example.com/"}}}, ""},
		{obj{"services": []string{"forum"}}, `"probes" are needed`},
		{obj{"services": []string{"forum"}, "probes": obj{"forum": []string{"http://forum.example/"}}}, "begins with https://"},
		{obj{"services": []string{"discord"}, "probes": obj{"forum": []string{"https://forum.example/"}}}, "not among the services"},
		{obj{"services": []string{"discord", "discord"}}, "twice"},
		{obj{"services": []string{"control"}}, "the name is taken"},
		{obj{"services": []string{"roblox"}}, `it goes to "main"`}, // it has no route of its own
		{obj{"services": []string{"claude"}}, "neural networks"},
		{obj{"services": []string{"youtube"}}, "YouTube stays"},
		{obj{"services": []string{"telegram"}}, "blocked by addresses"},
		{obj{"services": []string{"ru-blocked"}}, "a list of sites"},
		{obj{"services": []string{"nothing"}, "probes": obj{"nothing": []string{"https://example.com/"}}}, `it goes to "main"`},
		{obj{"services": []string{"discord"}, "strategy": "ALT5"}, "unknown field"},
	} {
		err := Check(mustJSON(t, r.adaptive3(dns, c.x)))
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%v: %v", c.x, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%v: %v, expected %q", c.x, err, c.want)
		}
	}
}

// Without the driver and the rights the core works, and says what is missing.
func TestFormat3AdaptiveWithout(t *testing.T) {
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		t.Skip("root has the rights")
	}
	r := newRig(t)
	dns, _ := dnsServer3(t)
	cfg := r.adaptive3(dns, obj{"services": []string{"discord"}, "driver": filepath.Join(t.TempDir(), "nothing")})
	r.start(cfg)
	if s := r.inst.Adaptive(); s.On || s.Problem == "" {
		t.Errorf("%+v", s)
	} else {
		t.Log(s.Problem)
	}
	if err := r.inst.Adapt(t.Context(), "discord"); err == nil {
		t.Error("a search without the driver")
	}
	r.alive(r.open("other.example", r.echo1, "x"), "it has nothing to do with it")
	r.alive(r.open("past.example", r.echo1, "x"), "past the servers")
	delete(cfg, "adaptive")
	r.must(cfg)
	if s := r.inst.Adaptive(); s.On || s.Problem != "" {
		t.Errorf("not wanted any more: %+v", s)
	}
	if x, err := r.inst.Explain(route.Conn{Network: "tcp", Domain: "discord.com", Port: 443}); err != nil || x.Route != "direct" {
		t.Errorf("%+v %v", x, err)
	}
	var restart *RestartError
	cfg["adaptive"] = obj{"services": []string{"claude"}}
	if err := r.reload(cfg); err == nil || errors.As(err, &restart) {
		t.Errorf("a mistake: %v", err)
	}
}
