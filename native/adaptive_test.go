//go:build !lite

package native

import (
	"errors"
	"strings"
	"sync/atomic"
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
	c.guard.opens = func(*guarded, []string) bool { return true }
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
				ready = ready && x.Parts[adaptive.Web].State == adaptive.StateReady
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

// What a driver or a firewall may do to us: everything that is caught is lost. The module has to notice it and step aside by itself.
func TestAdaptiveInTheWay(t *testing.T) {
	config := func(more string) []byte {
		return []byte(`{"version": 3, "log": {"level": "error"}, "default": "direct", "adaptive": {"services": ["game"], "define": [{"id": "game", "name": "Game` + more + `", "apps": ["game.exe"]}]}}`)
	}
	start := func(opens func(caught bool) bool) (*Core, *atomic.Int32) {
		c, err := New(Options{Config: config(""), Memory: MemoryOptions{Keep: true}, Dir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		opened := &atomic.Int32{}
		c.guard.openWire = func(adaptive.WireOptions) (adaptive.Wire, error) {
			opened.Add(1)
			return &quietWire{make(chan struct{})}, nil
		}
		c.guard.opens = func(x *guarded, _ []string) bool { return opens(c.guard.running() == x) }
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		return c, opened
	}
	until := func(c *Core, what string, ok func(AdaptiveStatus) bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !ok(c.Adaptive().(AdaptiveStatus)); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: %+v", what, c.Adaptive())
			}
		}
	}

	c, opened := start(func(caught bool) bool { return !caught })
	until(c, "it cuts the connections", func(s AdaptiveStatus) bool { return !s.On && s.Problem == inTheWay })
	if err := c.Reload(config("")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if s := c.Adaptive().(AdaptiveStatus); s.On || s.Problem != inTheWay || opened.Load() != 1 {
		t.Errorf("a change elsewhere switches it on again: %+v, opened %d times", s, opened.Load())
	}
	if err := c.Reload(config(" 2")); err != nil { // the owner has changed something about it: once more
		t.Fatal(err)
	}
	until(c, "tried again", func(s AdaptiveStatus) bool { return opened.Load() == 2 && !s.On && s.Problem == inTheWay })

	c, _ = start(func(bool) bool { return true })
	until(c, "everything works", func(s AdaptiveStatus) bool {
		return s.On && s.Problem == "" && len(s.Services) == 1 && s.Services[0].Parts[adaptive.Web].State == adaptive.StateReady
	})
	c, _ = start(func(bool) bool { return false })
	until(c, "no internet is not its fault", func(s AdaptiveStatus) bool { return !s.On && s.Problem != "" && s.Problem != inTheWay })
}
