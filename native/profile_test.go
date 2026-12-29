package native

import (
	"strings"
	"testing"
)

// What a profile does without, it says so, and says where to find it.
func TestProfile(t *testing.T) {
	snell := `{"version": 3, "servers": [{"id": "s", "protocol": "snell", "address": "192.0.2.1", "port": 1, "password": "p"}], "default": "s"}`
	switch err := Check([]byte(snell)); {
	case ProfileName == "Full" && err != nil:
		t.Fatal(err)
	case ProfileName != "Full" && (err == nil || !strings.Contains(err.Error(), "UniConnect Core Full")):
		t.Fatalf("%s: %v", ProfileName, err)
	}
	adaptive := `{"version": 3, "default": "direct", "adaptive": {"services": ["discord"]}}`
	switch err := Check([]byte(adaptive)); {
	case ProfileName != "Lite" && err != nil:
		t.Fatal(err)
	case ProfileName == "Lite" && (err == nil || !strings.Contains(err.Error(), "Lite Adaptive")):
		t.Fatal(err)
	}
	for _, p := range Protocols(false) {
		if !p.Here {
			t.Errorf("%s is not here", p.Type)
		}
	}
	if len(Protocols(true)) <= len(Protocols(false)) {
		t.Error("the list of everything is not longer")
	}
}
