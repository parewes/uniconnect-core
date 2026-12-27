package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/parewes/uniconnect-core/v2/unicore"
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
