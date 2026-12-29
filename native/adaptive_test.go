//go:build !lite

package native

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/parewes/uniconnect-core/v2/uni/adaptive"
)

// quietWire catches nothing.
type quietWire struct{ end chan struct{} }

func (w *quietWire) Read([]byte) (int, any, error) { <-w.end; return 0, nil, errors.New("closed") }
func (w *quietWire) Pass([]byte, any, bool) error  { return nil }
func (w *quietWire) Replace([][]byte, any) error   { return nil }
func (w *quietWire) Close() error                  { close(w.end); return nil }

// The core works with nothing but the adaptive module: no servers, no tunnel. A game is told by its program alone.
func TestAdaptiveAlone(t *testing.T) {
	api := freeAddress(t)
	config := func(more string) []byte {
		return []byte(`{"version": 3, "log": {"level": "error"}, "default": "direct",
			"experimental": {"clash_api": {"external_controller": "` + api + `", "secret": "s"}},
			"adaptive": {"services": ["game"` + more + `], "define": [{"id": "game", "name": "Game", "apps": ["game.exe"]},
				{"id": "site", "match": ["site.example", "full:one.example"]}]}}`)
	}
	c, err := New(Options{Config: config(""), Memory: MemoryOptions{Keep: true}, Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	opened := 0
	c.guard.openWire = func(adaptive.WireOptions) (adaptive.Wire, error) {
		opened++
		return &quietWire{make(chan struct{})}, nil
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	status := func() AdaptiveStatus { return c.Adaptive().(AdaptiveStatus) }
	wait := func(services int) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			s := status()
			ready := s.On && len(s.Services) == services
			for _, x := range s.Services {
				ready = ready && x.Parts[adaptive.Web].State == adaptive.StateSet
			}
			if ready {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%+v", s)
			}
		}
	}
	wait(1)
	if err := c.Reload(config(`, "site"`)); err != nil {
		t.Fatal(err)
	}
	wait(2)
	if err := c.Reload([]byte(strings.Replace(string(config("")), `"adaptive"`, `"x-adaptive"`, 1))); err == nil {
		t.Error("an unknown field is taken")
	}
	if !status().On || opened != 2 {
		t.Errorf("%+v, opened %d times", status(), opened)
	}
	if err := c.Reload([]byte(`{"version": 3, "log": {"level": "error"}, "default": "direct", "experimental": {"clash_api": {"external_controller": "` + api + `", "secret": "s"}}}`)); err != nil {
		t.Fatal(err)
	}
	if s := status(); s.On || s.Problem != "" {
		t.Errorf("%+v", s)
	}
}
