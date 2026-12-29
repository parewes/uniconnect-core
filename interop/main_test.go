package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/parewes/uniconnect-core/v2/interop/policyout"
	"github.com/parewes/uniconnect-core/v2/uni/adaptive"
	"github.com/parewes/uniconnect-core/v2/interop/unicore"
)

func TestServeCommands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "имя с пробелом.json")
	if err := os.WriteFile(path, []byte("cfg"), 0o600); err != nil {
		t.Fatal(err)
	}
	answers := []error{nil, &unicore.RestartError{What: "log"}, errors.New("first line\nsecond line")}
	var got []string
	reload := func(b []byte) error {
		got = append(got, string(b))
		return answers[len(got)-1]
	}
	renewed := 0
	renew := func([]byte) error { renewed++; return nil }
	in := "\nnonsense\nreload 1 " + path + "\r\nreload 2 " + path + "\nreload 3 " + path + "\nreload 4 " + path + ".no\nrenew 5 " + path + "\nreload 6 " + path
	var out bytes.Buffer
	serveCommands(strings.NewReader(in), &out, map[string]func([]byte) error{"reload": reload, "renew": renew}, nil)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	want := []string{"@reload 1 ok", "@reload 2 restart log", "@reload 3 error first line second line", "@reload 4 error ", "@reload 5 ok"}
	if len(lines) != len(want) {
		t.Fatalf("%q", lines)
	}
	for i := range want {
		if i == 3 && strings.HasPrefix(lines[i], want[i]) {
			continue
		}
		if lines[i] != want[i] {
			t.Errorf("%q, want %q", lines[i], want[i])
		}
	}
	if len(got) != 3 || got[0] != "cfg" || renewed != 1 {
		t.Errorf("%q, renewed %d", got, renewed)
	}
}

// lockedBuffer is read while others write.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) lines(n int) []string {
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		l.mu.Lock()
		s := strings.Split(strings.TrimSpace(l.b.String()), "\n")
		l.mu.Unlock()
		if len(s) >= n || time.Now().After(end) {
			slices.Sort(s)
			return s
		}
	}
}

type fakeCore struct{ asked chan string }

func (f fakeCore) Adaptive() policyout.AdaptiveStatus {
	return policyout.AdaptiveStatus{On: true, Services: []adaptive.Status{{Service: "discord"}}}
}

func (f fakeCore) Adapt(_ context.Context, service string) error {
	f.asked <- service
	if service != "discord" {
		return errors.New("no such service")
	}
	return nil
}

func TestServeAdaptive(t *testing.T) {
	var out lockedBuffer
	core := fakeCore{make(chan string, 2)}
	serveCommands(strings.NewReader("adaptive 1\nadaptive 2 discord\r\nadaptive 3 nothing\n"), &out, nil, core)
	lines := out.lines(3)
	if len(lines) != 3 || len(core.asked) != 2 {
		t.Fatalf("%q", lines)
	}
	for i, line := range lines {
		head := fmt.Sprintf("@adaptive %d ", i+1)
		var answer struct {
			On       bool
			Services []adaptive.Status
			Error    string
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, head)), &answer); err != nil || !strings.HasPrefix(line, head) {
			t.Fatalf("%q: %v", line, err)
		}
		if !answer.On || len(answer.Services) != 1 || (answer.Error != "") != (i == 2) {
			t.Errorf("%q", line)
		}
	}
}
