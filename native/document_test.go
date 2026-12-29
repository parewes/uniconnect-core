package native

import (
	"os"
	"strings"
	"testing"
)

// The table for people is the registry in other words. UPDATE_DOCS=1 writes it anew.
func TestProtocolsDocument(t *testing.T) {
	yes := func(b bool) string {
		if b {
			return "да"
		}
		return "—"
	}
	var b strings.Builder
	b.WriteString("# Реестр протоколов\n\nСделано из `native/protocols.go`; тот же список печатает `uniconnect-core protocols --all`. Тест следит, чтобы они не разошлись.\n\n")
	b.WriteString("`tested` — проверено с чужой программой из столбца «С чем»; `written` — написано и проверено только своими тестами; `no` — нет.\n")
	for _, h := range [][2]string{{"protocol", "Протоколы"}, {"transport", "Транспорты и маскировка"}, {"multiplexer", "Мультиплексоры"}, {"group", "Группы серверов"}, {"feature", "Возможности"}} {
		b.WriteString("\n## " + h[1] + "\n\n| Имя | Что это | Lite | Lite Adaptive | Full | UDP | Состояние | С чем | Замечание |\n|---|---|---|---|---|---|---|---|---|\n")
		for _, p := range Protocols(true) {
			if p.Kind == h[0] {
				b.WriteString("| `" + strings.Join([]string{p.Type + "`", p.Name, yes(p.Lite), yes(p.Adaptive), yes(p.Full), p.UDP, p.Status, p.With, p.Note}, " | ") + " |\n")
			}
		}
	}
	const file = "../docs/PROTOCOLS.md"
	if os.Getenv("UPDATE_DOCS") != "" {
		if err := os.WriteFile(file, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	have, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(string(have), "\r\n", "\n") != b.String() {
		t.Error("docs/PROTOCOLS.md is out of date: UPDATE_DOCS=1 go test ./native -run ProtocolsDocument")
	}
}
