package adaptive

import (
	"bytes"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

// Whatever is made up, the server gets exactly what the program has sent, and no packet is too long.
func TestInvent(t *testing.T) {
	hellos := map[string][]byte{"small": chromeHello(t, utls.HelloChrome_120, blocked), "big": chromeHello(t, utls.HelloChrome_Auto, blocked), "http": []byte(request)}
	r := rand.New(rand.NewPCG(1, 2))
	kinds := map[string]int{}
	seen := map[string]bool{}
	var like *Strategy
	for range 600 {
		s := invent(r, Web, like)
		if err := s.check(Web); err != nil {
			t.Fatalf("%+v: %v", s, err)
		}
		if s.ID != s.mark() || !strings.HasPrefix(s.Name, "Свой: ") {
			t.Fatalf("%+v", s)
		}
		seen[s.ID] = true
		if s.Cut != nil {
			kinds[s.Cut.Kind]++
		}
		if like = &s; r.IntN(5) == 0 {
			like = nil
		}
		for name, data := range hellos {
			for _, stamps := range []bool{false, true} {
				c := client{stamps: stamps, seq: 0xffffff00}
				first, _ := parsePacket(c.packets(data, 1400)[0])
				h, _ := readHello(data)
				out := s.tcp(&first, data, &h)
				if out == nil {
					continue
				}
				if len(out) > mostExtra+20 {
					t.Errorf("%s, %s: %d packets", s.Name, name, len(out))
				}
				sv := newServer(c.seq)
				for _, b := range out {
					if len(b) > 1500 {
						t.Errorf("%s, %s: a packet of %d bytes", s.Name, name, len(b))
					}
					sv.take(b)
				}
				if sv.bad != "" || !bytes.Equal(sv.got, data) {
					t.Fatalf("%+v %+v, %s: the server has got %d bytes of %d %s", s, s.Cut, name, len(sv.got), len(data), sv.bad)
				}
			}
		}
	}
	if len(kinds) != len(cutKinds) || len(seen) < 300 {
		t.Errorf("%v, different ones: %d", kinds, len(seen))
	}
	for range 200 {
		if s := invent(r, Quic, nil); s.check(Quic) != nil || s.Cut != nil || s.Refuse {
			t.Fatalf("%+v", s)
		}
	}
}

func TestCheckOwn(t *testing.T) {
	for name, s := range map[string]Strategy{
		"does nothing":         {},
		"the server believes":  {Fakes: []Fake{{Host: decoyHost, Repeat: 3}}},
		"inside of the window": {Fakes: []Fake{{Host: decoyHost, Repeat: 3, Fool: Fool{Seq: 100}}}},
		"a flood":              {Fakes: []Fake{{Host: decoyHost, Repeat: 5000, Fool: past}}},
		"the name of a bank":   {Fakes: []Fake{{Host: "bank.example", Repeat: 3, Fool: past}}},
		"nowhere to cut":       {Cut: &Cut{Kind: cutSplit}},
		"an unknown place":     {Cut: &Cut{Kind: cutSplit, At: []string{"99"}}},
		"parts that are taken": {Cut: &Cut{Kind: cutFaked, At: []string{"midsld"}, Repeat: 2}},
		"no web at all":        {Refuse: true},
	} {
		if s.check(Web) == nil {
			t.Errorf("%s: taken", name)
		}
	}
	for i := range tcpStrategies { // the ready ones are within the same limits
		if err := tcpStrategies[i].check(Web); err != nil {
			t.Errorf("%s: %v", tcpStrategies[i].ID, err)
		}
	}
}

// None of the ready ones helps: the picker makes one that does, keeps it, and the owner can name it, switch it off and delete it.
func TestOwnStrategies(t *testing.T) {
	w := &world{opens: func(_, _, link, s string) bool {
		return link == "https://control.example" || strings.HasPrefix(s, "own-")
	}}
	path := filepath.Join(t.TempDir(), "adaptive.json")
	p := searchOwn(t, w, path, 5, svc)
	r := pick(t, p, "svc")[Web]
	own := p.Own()
	if r.State != StateFound || !r.New || len(own) != 1 || own[0].ID != r.Strategy || own[0].For != "svc" || own[0].Part != Web {
		t.Fatalf("%+v, %+v", r, own)
	}
	id := own[0].ID
	if how := w.e.Strategy("svc", Web); how == nil || how.ID != id {
		t.Fatalf("%+v", how)
	}
	// it is there after a new start, and is the first to be tried
	p = searchOwn(t, w, path, 5, svc)
	if r := pick(t, p, "svc")[Web]; !r.Known || r.Strategy != id {
		t.Fatalf("%+v", r)
	}
	tag, off := "  Дом  ", true
	if err := p.Change(id, &tag, nil); err != nil || p.Own()[0].Title() != "Дом" {
		t.Fatal(err, p.Own())
	}
	if bad := "two\nlines"; p.Change(id, &bad, nil) == nil || p.Change("own-nobody", &tag, nil) == nil {
		t.Error("taken")
	}
	// switched off: another one is made
	if err := p.Change(id, nil, &off); err != nil {
		t.Fatal(err)
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: %+v", what, p.Own())
			}
		}
	}
	other := func() *Strategy {
		how := w.e.Strategy("svc", Web)
		if how == nil || how.ID == id {
			return nil
		}
		return how
	}
	wait("another one", func() bool { return other() != nil && len(p.Own()) == 2 })
	second := other().ID
	if err := p.Drop(second); err != nil {
		t.Fatal(err)
	}
	for _, o := range p.Own() {
		if o.ID == second {
			t.Error("it is still there")
		}
	}
	if p.Drop("own-nobody") == nil {
		t.Error("something was deleted")
	}
	// the memory does not grow without an end, and what the owner has named stays
	for range 3 * mostOwn {
		s := invent(rand.New(rand.NewPCG(rand.Uint64(), 1)), Web, nil)
		p.store.keep(&s, Web, "svc")
	}
	named := false
	for _, o := range p.Own() {
		named = named || o.Tag == "Дом"
	}
	if len(p.Own()) > mostOwn || !named {
		t.Errorf("%d, named %v", len(p.Own()), named)
	}
}
