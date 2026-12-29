package subscription

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/parewes/uniconnect-core/v2/native"
)

const (
	trojanA = "trojan://secret@a.example:443?sni=a.example#%D0%9D%D0%B8%D0%B4%D0%B5%D1%80%D0%BB%D0%B0%D0%BD%D0%B4%D1%8B"
	trojanB = "trojan://secret@b.example:443?sni=b.example#B"
)

func one(t *testing.T, r Request) Answer {
	t.Helper()
	raw, err := json.Marshal([]Request{r})
	if err != nil {
		t.Fatal(err)
	}
	out, err := ImportAll(raw)
	if err != nil {
		t.Fatal(err)
	}
	return out[0]
}

func TestLinks(t *testing.T) {
	a := one(t, Request{ID: "sub", Many: true, Text: trojanA + "\n" + trojanB + "\nnot a link\n"})
	if a.Error != "" || a.Format != "links" || len(a.Servers) != 2 || len(a.Warnings) == 0 {
		t.Fatalf("%+v", a)
	}
	if a.Servers[0].Name != "Нидерланды" || !strings.HasPrefix(a.Servers[0].ID, "sub-") {
		t.Fatalf("%+v", a.Servers[0])
	}
	packed := one(t, Request{ID: "sub", Many: true, Text: base64.StdEncoding.EncodeToString([]byte(trojanA + "\n" + trojanB))})
	other := one(t, Request{ID: "sub", Many: true, Text: strings.Replace(trojanB, "#B", "#New", 1) + "\n" + trojanA})
	if packed.Servers[0].ID != a.Servers[0].ID || other.Servers[0].ID != a.Servers[1].ID || other.Servers[1].ID != a.Servers[0].ID {
		t.Fatal("the ids depend on names, order or base64")
	}
	double := one(t, Request{ID: "sub", Many: true, Text: trojanA + "\n" + trojanA})
	if len(double.Servers) != 2 || double.Servers[0].ID == double.Servers[1].ID {
		t.Fatalf("%+v", double.Servers)
	}
}

func TestOneLink(t *testing.T) {
	if a := one(t, Request{ID: "nl", Text: trojanA}); a.Error != "" || len(a.Servers) != 1 || a.Servers[0].ID != "nl" {
		t.Fatalf("%+v", a)
	}
	for _, bad := range []string{"", "<html>", "ftp://x.example", trojanA + "\n" + trojanB} {
		if a := one(t, Request{ID: "nl", Text: bad}); a.Error == "" || len(a.Servers) != 0 {
			t.Fatalf("%q: %+v", bad, a)
		}
	}
	if a := one(t, Request{ID: "nl", Text: "trojan://secret@:0"}); strings.Contains(a.Error, "secret") {
		t.Fatal("the error has the password in it")
	}
}

func TestClash(t *testing.T) {
	a := one(t, Request{ID: "sub", Many: true, Text: "port: 7890\nproxies:\n  - {name: A, type: trojan, server: a.example, port: 443, password: p, sni: a.example}\n"})
	if a.Error != "" || a.Format != "clash" || len(a.Servers) != 1 || a.Servers[0].Name != "A" {
		t.Fatalf("%+v", a)
	}
}

func TestXray(t *testing.T) {
	server := func(tag, host string) string {
		return `{"tag": "` + tag + `", "protocol": "trojan", "settings": {"servers": [{"address": "` + host + `", "port": 443, "password": "p"}]},
			"streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "` + host + `"}}}`
	}
	a := one(t, Request{ID: "sub", Many: true, Text: `[
		{"remarks": "First", "outbounds": [` + server("proxy", "a.example") + `, {"tag": "direct", "protocol": "freedom"}]},
		{"remarks": "Both", "outbounds": [` + server("p1", "b.example") + `, ` + server("p2", "c.example") + `],
		 "routing": {"balancers": [{"tag": "all", "selector": ["p"]}]}}]`})
	if a.Error != "" || a.Format != "xray" || len(a.Servers) != 3 || len(a.Groups) != 1 {
		t.Fatalf("%+v", a)
	}
	if a.Servers[0].Name != "First" || a.Groups[0].Name != "Both" || len(a.Groups[0].Members) != 2 {
		t.Fatalf("%+v %+v", a.Servers[0], a.Groups[0])
	}
}

func TestSingBox(t *testing.T) {
	a := one(t, Request{ID: "sub", Many: true, Text: `{"outbounds": [
		{"type": "selector", "tag": "pick", "outbounds": ["auto", "x", "gone"], "default": "x"},
		{"type": "urltest", "tag": "auto", "outbounds": ["x"]},
		{"type": "trojan", "tag": "x", "server": "a.example", "server_port": 443, "password": "p", "tls": {"enabled": true, "server_name": "a.example"}},
		{"type": "direct", "tag": "direct"}]}`})
	if a.Error != "" || a.Format != "sing-box" || len(a.Servers) != 1 || len(a.Groups) != 2 {
		t.Fatalf("%+v", a)
	}
	if g := a.Groups[0]; len(g.Members) != 2 || g.Default != a.Servers[0].ID || g.Members[0] != a.Groups[1].ID {
		t.Fatalf("%+v", g)
	}
}

// What the import gives, the core takes: servers and groups go into a config of version 3 as they are.
func TestCoreTakesIt(t *testing.T) {
	a := one(t, Request{ID: "sub", Many: true, Text: trojanA + "\n" + trojanB})
	raw, err := json.Marshal(map[string]any{
		"version": 3, "log": map[string]any{"level": "error"}, "servers": a.Servers,
		"groups":  []any{map[string]any{"id": "all", "type": "urltest", "members": []string{a.Servers[0].ID, a.Servers[1].ID}}},
		"default": "all",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := native.Check(raw); err != nil {
		t.Fatal(err)
	}
}
