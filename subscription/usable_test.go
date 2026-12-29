//go:build lite

package subscription

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/parewes/uniconnect-core/v2/native"
)

const (
	id  = "b831381d-6324-4d53-ad4f-8cda48b30811"
	key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	vision    = "vless://" + id + "@a.example:443?security=reality&pbk=" + key + "&sid=ab&sni=s.example&fp=chrome&flow=xtls-rprx-vision&type=tcp#Vision"
	xhttp     = "vless://" + id + "@b.example:443?security=reality&pbk=" + key + "&sid=ab&sni=s.example&fp=chrome&type=xhttp&path=%2Fx&mode=auto&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%2C%22xmux%22%3A%7B%22maxConcurrency%22%3A%2216-32%22%7D%7D#XHTTP"
	websocket = "vless://" + id + "@c.example:443?security=tls&sni=c.example&type=ws&path=%2Fws&host=c.example#WebSocket"
	hysteria  = "hysteria2://password@d.example:443?sni=d.example#Hysteria"
	wireguard = "wireguard://" + key + "%3D@e.example:51820?publickey=" + key + "%3D&address=10.0.0.2%2F32#WireGuard"
	trojan    = "trojan://secret@f.example:443?sni=f.example#Trojan"
	snell     = "snell://secret-long-enough@h.example:443?version=4#Snell"
	shadow    = "ss://YWVzLTEyOC1nY206c2VjcmV0@g.example:443#Shadowsocks"
)

func ask(t *testing.T, r Request) Answer {
	t.Helper()
	raw, err := json.Marshal([]Request{r})
	if err != nil {
		t.Fatal(err)
	}
	out, err := ImportAll(raw)
	if err != nil {
		t.Fatal(err)
	}
	out[0].OnlyUsable()
	return out[0]
}

// Everything that the subscription of the owner has goes in, and the core takes it.
func TestOwnProtocols(t *testing.T) {
	a := ask(t, Request{ID: "sub", Many: true, Text: strings.Join([]string{vision, xhttp, websocket, hysteria, wireguard}, "\n")})
	if a.Error != "" || len(a.Servers) != 5 || len(a.Warnings) != 0 {
		t.Fatalf("%+v", a)
	}
	var members []string
	for _, s := range a.Servers {
		members = append(members, s.ID)
	}
	raw, err := json.Marshal(map[string]any{"version": 3, "log": map[string]any{"level": "error"}, "servers": a.Servers,
		"groups": []any{map[string]any{"id": "all", "type": "urltest", "members": members}}, "default": "all"})
	if err != nil {
		t.Fatal(err)
	}
	if err := native.Check(raw); err != nil {
		t.Fatal(err)
	}
}

// What this build of the core does not have is left out, and it is said. The names of the servers are there, the passwords are not.
func TestOthersAreLeftOut(t *testing.T) {
	many := func(text string) Answer { return ask(t, Request{ID: "sub", Many: true, Text: text}) }
	if a := many(strings.Join([]string{vision, trojan, shadow}, "\n")); a.Error != "" || len(a.Servers) != 3 || len(a.Warnings) != 0 {
		t.Fatalf("%+v", a)
	}
	a := many(vision + "\n" + snell)
	if native.ProfileName == "Full" {
		if len(a.Servers) != 2 || len(a.Warnings) != 0 {
			t.Fatalf("%+v", a)
		}
		return
	}
	if a.Error != "" || len(a.Servers) != 1 || a.Servers[0].Name != "Vision" || len(a.Warnings) != 1 {
		t.Fatalf("%+v", a)
	}
	if said := a.Warnings[0]; !strings.Contains(said, "Snell") || !strings.Contains(said, "Core Full") || strings.Contains(said, "secret") {
		t.Fatal(said)
	}
	if a := many(snell); a.Error == "" || len(a.Servers) != 0 {
		t.Fatalf("%+v", a)
	}
	if a := ask(t, Request{ID: "one", Text: snell}); !strings.Contains(a.Error, "snell") || strings.Contains(a.Error, "secret") {
		t.Fatalf("%+v", a)
	}

	a = many(`{"outbounds": [
		{"type": "selector", "tag": "pick", "outbounds": ["old", "auto", "x"], "default": "x"},
		{"type": "urltest", "tag": "auto", "outbounds": ["x", "y"]},
		{"type": "urltest", "tag": "old", "outbounds": ["x"]},
		{"type": "snell", "tag": "x", "server": "a.example", "server_port": 443, "version": 4, "psk": "secret-long-enough"},
		{"type": "vless", "tag": "y", "server": "b.example", "server_port": 443, "uuid": "` + id + `", "tls": {"enabled": true, "server_name": "b.example"}}]}`)
	if a.Error != "" || len(a.Servers) != 1 || len(a.Groups) != 2 {
		t.Fatalf("%+v", a)
	}
	if pick := a.Groups[0]; len(pick.Members) != 1 || pick.Members[0] != a.Groups[1].ID || pick.Default != "" {
		t.Fatalf("%+v", pick)
	}
	if auto := a.Groups[1]; len(auto.Members) != 1 || auto.Members[0] != a.Servers[0].ID {
		t.Fatalf("%+v", auto)
	}
}
