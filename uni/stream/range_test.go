package stream

import (
	"encoding/json"
	"testing"
)

func TestRangeThereAndBack(t *testing.T) {
	for _, r := range []Range{{}, {5, 5}, {5, 10}, {-1, -1}, {-5, -1}, {-1, 7}} {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var back Range
		if err := json.Unmarshal(b, &back); err != nil || back != r {
			t.Errorf("%v: %s: %v, %v", r, b, back, err)
		}
	}
	x := XHTTP{Mode: "auto", XPaddingBytes: Range{100, 1000}, Xmux: Reuse{MaxConcurrency: Range{16, 32}}}
	b, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	var back XHTTP
	if err := json.Unmarshal(b, &back); err != nil || back != x {
		t.Errorf("%s: %+v, %v", b, back, err)
	}
}
