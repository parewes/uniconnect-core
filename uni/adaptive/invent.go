package adaptive

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// When none of the ready strategies helps, the picker makes new ones: it puts the same tricks together in another way, within
// limits that keep them harmless, tries them on the links of the service and keeps what has worked under a name of its own.

// The limits of what is made. A server gets exactly what the program has sent with any of these.
const (
	mostFakes    = 2
	mostRepeat   = 12
	mostCuts     = 4
	leastOverlap = 200
	mostOverlap  = 700
	mostGrow     = 64
	mostExtra    = 60 // packets more than without the strategy
)

// decoys are names in fakes: big sites that open everywhere. Nobody connects to them.
var decoys = []string{decoyHost, "ozon.ru", "www.iana.org"}

var (
	fools    = []Fool{past, old, both, {Seq: 17000, Ack: 66000}, {Seq: 25000, Ack: 66000}, {Time: 600000, Seq: 10000}}
	cutAts   = []string{"1", "2", "3", "sld", "sld+1", "sld+2", "sld+3", "midsld-1", "midsld", "midsld+1", "midsld+2", "endhost-3", "endhost-2", "endhost-1"}
	cutKinds = []string{cutSplit, cutDisorder, cutHost, cutFaked}
)

// Own is a strategy that the picker has made, with what its owner says about it.
type Own struct {
	Strategy
	Part    string    `json:"part"`
	For     string    `json:"for"` // the service it was found for
	Off     bool      `json:"off,omitempty"`
	Made    time.Time `json:"made"`
	Tag     string    `json:"tag,omitempty"` // of the owner
	LastWin time.Time `json:"last_win,omitzero"`
}

// Title is what people see.
func (o *Own) Title() string {
	if o.Tag != "" {
		return o.Tag
	}
	return o.Name
}

// safe says whether there are connections on which the server does not believe such a packet; which ones, usable says.
func (f Fool) safe() bool { return f.Seq > maxHello || f.Time > 0 }

// check says why a strategy must not be used: it was changed by hand, or a mistake is in the way it was made.
func (s *Strategy) check(part string) error {
	extra := 0
	if len(s.Fakes) > mostFakes {
		return errors.New("too many fakes")
	}
	for _, f := range s.Fakes {
		if f.Repeat < 1 || f.Repeat > mostRepeat {
			return fmt.Errorf("a fake goes 1 to %d times, not %d", mostRepeat, f.Repeat)
		}
		if f.Host != "" && !slices.Contains(decoys, f.Host) {
			return fmt.Errorf("%q is not a name for a fake", f.Host)
		}
		if part == Web && !f.Fool.safe() { // the server would take the fake for the real one
			return errors.New("a fake that the server would believe")
		}
		extra += f.Repeat
	}
	if s.Grow < 0 || s.Grow > mostGrow {
		return errors.New("grow is too long")
	}
	if part != Web {
		if s.Cut != nil {
			return errors.New("packets are not cut")
		}
		return nil
	}
	if s.Grow != 0 || s.Decoy || s.Refuse {
		return errors.New("this is for QUIC")
	}
	c := s.Cut
	if c == nil {
		if len(s.Fakes) == 0 {
			return errors.New("it does nothing")
		}
		return nil
	}
	if !slices.Contains(cutKinds, c.Kind) {
		return fmt.Errorf("unknown cut %q", c.Kind)
	}
	if len(c.At) > mostCuts || c.Kind != cutHost && len(c.At) == 0 {
		return errors.New("bad places to cut")
	}
	for _, at := range c.At {
		if !slices.Contains(cutAts, at) {
			return fmt.Errorf("unknown place %q", at)
		}
	}
	if c.Overlap != 0 && (c.Kind != cutSplit || c.Overlap < leastOverlap || c.Overlap > mostOverlap) {
		return errors.New("bad overlap")
	}
	if c.Host != "" && !slices.Contains(decoys, c.Host) {
		return fmt.Errorf("%q is not a name for a fake", c.Host)
	}
	if c.Kind == cutHost || c.Kind == cutFaked {
		if !c.Fool.safe() {
			return errors.New("parts that the server would believe")
		}
		if c.Repeat < 1 || c.Repeat > mostRepeat {
			return errors.New("bad repeat")
		}
		extra += 2 * c.Repeat * max(1, len(c.At))
	}
	if extra > mostExtra {
		return errors.New("too many packets")
	}
	return nil
}

// mark is the same for the same strategy, whatever it is called.
func (s Strategy) mark() string {
	s.ID, s.Name = "", ""
	b, _ := json.Marshal(s)
	h := sha256.Sum256(b)
	return "own-" + hex.EncodeToString(h[:5])
}

// describe is a name out of what the strategy does.
func (s *Strategy) describe() string {
	var parts []string
	for _, f := range s.Fakes {
		what := "подмена"
		if f.Host == "" {
			what = "пустая подмена"
		}
		parts = append(parts, what+" ×"+strconv.Itoa(f.Repeat))
	}
	if c := s.Cut; c != nil {
		what := map[string]string{cutSplit: "разрезание", cutDisorder: "перестановка", cutHost: "ложное имя", cutFaked: "ложные фрагменты"}[c.Kind]
		if n := len(c.At); n > 1 {
			what += " на " + strconv.Itoa(n+1)
		}
		if c.Overlap > 0 {
			what += " с наложением " + strconv.Itoa(c.Overlap)
		}
		parts = append(parts, what)
	}
	if s.Grow > 0 {
		parts = append(parts, "длина +"+strconv.Itoa(s.Grow))
	}
	if s.Decoy {
		parts = append(parts, "другая версия")
	}
	return "Свой: " + strings.Join(parts, ", ")
}

func pickOne[T any](r *rand.Rand, list []T) T { return list[r.IntN(len(list))] }

// invent makes a strategy for a part. like is one that has helped a little: the new one differs from it in one thing.
func invent(r *rand.Rand, part string, like *Strategy) Strategy {
	for range 100 {
		var s Strategy
		if like != nil && r.IntN(4) > 0 {
			s = vary(r, part, *like)
		} else {
			s = compose(r, part)
		}
		if s.check(part) == nil {
			s.ID, s.Name = s.mark(), s.describe()
			return s
		}
	}
	s := Strategy{Fakes: []Fake{{Host: decoyHost, Repeat: 6, Fool: past}}} // it never comes to this
	s.ID, s.Name = s.mark(), s.describe()
	return s
}

func compose(r *rand.Rand, part string) (s Strategy) {
	fake := func() Fake {
		f := Fake{Host: pickOne(r, decoys), Repeat: 2 + r.IntN(mostRepeat-1)}
		if part == Web {
			f.Fool = pickOne(r, fools)
			if r.IntN(4) == 0 {
				f.Host = ""
			}
		}
		return f
	}
	if part != Web {
		for range 1 + r.IntN(mostFakes) {
			s.Fakes = append(s.Fakes, fake())
		}
		s.Grow, s.Decoy = r.IntN(3)*16, r.IntN(3) == 0
		return
	}
	for range r.IntN(mostFakes + 1) {
		s.Fakes = append(s.Fakes, fake())
	}
	if len(s.Fakes) > 0 && r.IntN(4) == 0 {
		return
	}
	s.Cut = cut(r)
	return
}

func places(r *rand.Rand, n int) []string {
	list := slices.Clone(cutAts)
	r.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	list = list[:n]
	slices.SortFunc(list, func(a, b string) int { return slices.Index(cutAts, a) - slices.Index(cutAts, b) })
	return list
}

func cut(r *rand.Rand) *Cut {
	c := &Cut{Kind: pickOne(r, cutKinds), ZeroID: r.IntN(3) == 0}
	switch c.Kind {
	case cutHost:
		c.Host, c.Repeat, c.Fool = pickOne(r, decoys), 1+r.IntN(6), pickOne(r, fools)
	case cutFaked:
		c.At, c.Repeat, c.Fool = places(r, 1+r.IntN(2)), 1+r.IntN(6), pickOne(r, fools)
	case cutSplit:
		c.At = places(r, 1+r.IntN(mostCuts))
		if r.IntN(2) == 0 {
			c.Overlap, c.Host = leastOverlap+r.IntN(mostOverlap-leastOverlap+1), pickOne(r, decoys)
		}
	default:
		c.At = places(r, 1+r.IntN(mostCuts))
	}
	return c
}

// vary changes one thing.
func vary(r *rand.Rand, part string, s Strategy) Strategy {
	s.Fakes = slices.Clone(s.Fakes)
	if s.Cut != nil {
		c := *s.Cut
		c.At = slices.Clone(c.At)
		s.Cut = &c
	}
	switch what := r.IntN(5); {
	case what == 0 && len(s.Fakes) > 0:
		s.Fakes[r.IntN(len(s.Fakes))].Repeat = 1 + r.IntN(mostRepeat)
	case what == 1 && len(s.Fakes) > 0 && part == Web:
		s.Fakes[r.IntN(len(s.Fakes))].Fool = pickOne(r, fools)
	case what == 2 && len(s.Fakes) < mostFakes:
		s.Fakes = append(s.Fakes, compose(r, part).Fakes...)
		s.Fakes = s.Fakes[:min(len(s.Fakes), mostFakes)]
	case part != Web:
		s.Grow, s.Decoy = r.IntN(mostGrow/16+1)*16, r.IntN(2) == 0
	case s.Cut == nil:
		s.Cut = cut(r)
	case what == 3 && len(s.Cut.At) > 0:
		s.Cut.At = places(r, 1+r.IntN(mostCuts))
	case s.Cut.Kind == cutSplit:
		s.Cut.Overlap, s.Cut.Host = leastOverlap+r.IntN(mostOverlap-leastOverlap+1), pickOne(r, decoys)
	default:
		s.Cut.ZeroID = !s.Cut.ZeroID
		if s.Cut.Fool != (Fool{}) {
			s.Cut.Fool = pickOne(r, fools)
		}
	}
	return s
}

// ---------- the owner's hand ----------

const mostOwn = 40 // the oldest that nobody uses go first

var errNoOwn = errors.New("adaptive: there is no such strategy")

// Own lists what the picker has made.
func (p *Picker) Own() []Own { return p.store.own() }

// Change gives an own strategy another tag, or switches it on or off; nil: as it is. A strategy that is switched off is not used
// any more, and the services that had it get another one.
func (p *Picker) Change(id string, tag *string, off *bool) error {
	if tag != nil {
		if t := strings.TrimSpace(*tag); utf8.RuneCountInString(t) > 60 || strings.ContainsAny(t, "\r\n\t") {
			return errors.New("adaptive: a tag is one line of at most 60 letters")
		}
	}
	if err := p.store.change(id, func(o *Own) {
		if tag != nil {
			o.Tag = strings.TrimSpace(*tag)
		}
		if off != nil {
			o.Off = *off
		}
	}); err != nil {
		return err
	}
	if off != nil && *off {
		p.replace(id)
	}
	return nil
}

// Drop deletes an own strategy.
func (p *Picker) Drop(id string) error {
	if err := p.store.drop(id); err != nil {
		return err
	}
	p.replace(id)
	return nil
}

// replace looks for another way for whoever uses the strategy now.
func (p *Picker) replace(id string) {
	for _, name := range p.order {
		s := p.services[name]
		found := false
		for _, part := range s.parts() {
			if how := p.engine.Strategy(name, part); how != nil && how.ID == id {
				p.engine.Set(name, part, nil)
				found = true
			}
		}
		if found {
			p.background(func() { _, _ = p.search(p.ctx, s, true) })
		}
	}
}

func (s *Store) own() []Own {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.d.Own)
}

func (s *Store) change(id string, f func(*Own)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.d.Own {
		if s.d.Own[i].ID == id {
			f(&s.d.Own[i])
			s.save()
			return nil
		}
	}
	return errNoOwn
}

func (s *Store) drop(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.d.Own)
	s.d.Own = slices.DeleteFunc(s.d.Own, func(o Own) bool { return o.ID == id })
	if len(s.d.Own) == n {
		return errNoOwn
	}
	s.forget(id)
	s.save()
	return nil
}

// forget takes a strategy out of what is remembered for the networks; under mu.
func (s *Store) forget(id string) {
	for _, services := range s.d.Networks {
		for _, parts := range services {
			for part, r := range parts {
				if r.Strategy == id {
					delete(parts, part)
				}
			}
		}
	}
	delete(s.d.Wins, id)
}

// keep remembers a strategy that has just worked.
func (s *Store) keep(how *Strategy, part, service string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Truncate(time.Second)
	for i := range s.d.Own {
		if s.d.Own[i].ID == how.ID {
			s.d.Own[i].LastWin = now
			return
		}
	}
	s.d.Own = append(s.d.Own, Own{Strategy: *how, Part: part, For: service, Made: now, LastWin: now})
	for len(s.d.Own) > mostOwn {
		oldest := 0
		for i, o := range s.d.Own {
			if o.Tag == "" && (s.d.Own[oldest].Tag != "" || o.LastWin.Before(s.d.Own[oldest].LastWin)) {
				oldest = i
			}
		}
		s.forget(s.d.Own[oldest].ID)
		s.d.Own = slices.Delete(s.d.Own, oldest, oldest+1)
	}
}

// strategies of a part: the ready ones and those of the owner that are switched on.
func (p *Picker) strategies(part string) (out []*Strategy) {
	list := strategies(part)
	for i := range list {
		out = append(out, &list[i])
	}
	for _, o := range p.store.own() {
		if o.Part == part && !o.Off && o.Strategy.check(part) == nil {
			how := o.Strategy
			how.Name = o.Title()
			out = append(out, &how)
		}
	}
	return
}
