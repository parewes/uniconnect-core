package stream

import (
	"encoding/json"
	"testing"

	"golang.org/x/net/http2/hpack"
)

func TestRange(t *testing.T) {
	for in, want := range map[string]Range{`5`: {5, 5}, `"5"`: {5, 5}, `"5-10"`: {5, 10}, `"10-5"`: {5, 10}, `"-1"`: {-1, -1}, `""`: {}, `null`: {}} {
		var r Range
		if err := json.Unmarshal([]byte(in), &r); err != nil || r != want {
			t.Errorf("%s: %v %v, want %v", in, r, err, want)
		}
	}
	var r Range
	if json.Unmarshal([]byte(`"a-b"`), &r) == nil {
		t.Error("a-b was accepted")
	}
}

func TestGRPCPath(t *testing.T) {
	for _, c := range []struct {
		name  string
		multi bool
		want  string
	}{
		{"g", false, "/g/Tun"}, {"g", true, "/g/TunMulti"}, {"a/b", false, "/a%2Fb/Tun"},
		{"/my/path/One|Many", false, "/my/path/One"}, {"/my/path/One|Many", true, "/my/path/Many"},
	} {
		if got := grpcPath(c.name, c.multi); got != c.want {
			t.Errorf("%q multi=%v: %s, want %s", c.name, c.multi, got, c.want)
		}
	}
}

func TestEarlyData(t *testing.T) {
	if p, n := earlyData("/ws?ed=2048&x=1"); p != "/ws?x=1" || n != 2048 {
		t.Error(p, n)
	}
	if p, n := earlyData("/ws?x=1"); p != "/ws?x=1" || n != 0 {
		t.Error(p, n)
	}
}

func TestTokenish(t *testing.T) {
	for _, size := range []int{100, 333, 1000} {
		if n := int(hpack.HuffmanEncodeLength(tokenish(size))); n < size-2 || n > size+2 {
			t.Errorf("%d bytes instead of %d", n, size)
		}
	}
}

func TestXHTTPOptions(t *testing.T) {
	var o XHTTP
	if err := json.Unmarshal([]byte(`{"mode":"packet-up","xPaddingBytes":"100-200","scMaxEachPostBytes":500000,"xmux":{"maxConcurrency":"16-32"}}`), &o); err != nil {
		t.Fatal(err)
	}
	if err := o.normalize(); err != nil {
		t.Fatal(err)
	}
	if o.XPaddingBytes != (Range{100, 200}) || o.ScMaxEachPostBytes.From != 500000 || o.Xmux.MaxConnections.To != 0 || o.UplinkHTTPMethod != "POST" {
		t.Errorf("%+v", o)
	}
	for _, bad := range []XHTTP{{Mode: "x"}, {UplinkHTTPMethod: "get"}, {SeqPlacement: "body"},
		{Xmux: Reuse{MaxConnections: Range{1, 1}, MaxConcurrency: Range{1, 1}}}} {
		if bad.normalize() == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
}
