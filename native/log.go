package native

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	levelDebug = iota
	levelInfo
	levelWarn
	levelError
	levelNothing
)

// The names are those of sing-box, so that a config suits both cores.
var logLevels = map[string]int{"trace": levelDebug, "debug": levelDebug, "": levelInfo, "info": levelInfo, "warn": levelWarn, "warning": levelWarn,
	"error": levelError, "fatal": levelNothing, "panic": levelNothing, "silent": levelNothing}

var levelNames = [...]string{"DEBUG", "INFO", "WARN", "ERROR"}

const (
	oftenEvery  = 10 * time.Second
	mostWaiting = 256 // lines for somebody who reads slowly
)

// logger writes lines to stderr and to those who listen over the API. Passwords and keys never get here: servers are only
// named by their ids. The same warning again and again is one line with a count.
type logger struct {
	level     atomic.Int32
	timestamp atomic.Bool

	mu        sync.Mutex
	last      map[string]*repeated
	listeners map[*listener]struct{}
	most      atomic.Int32 // the least important level that somebody listens to
}

type repeated struct {
	at      time.Time
	skipped int
}

// Line of the log, for the API.
type Line struct {
	Type    string    `json:"type"`
	Payload string    `json:"payload"`
	Time    time.Time `json:"time"`
}

type listener struct {
	level int
	lines chan Line
}

func newLogger(o logOptions) *logger {
	l := &logger{last: map[string]*repeated{}, listeners: map[*listener]struct{}{}}
	l.most.Store(levelNothing)
	l.set(o)
	return l
}

func (l *logger) set(o logOptions) {
	level := logLevels[o.Level]
	if o.Disabled {
		level = levelNothing
	}
	l.level.Store(int32(level))
	l.timestamp.Store(o.Timestamp)
}

// listen gives the lines of a level and those that matter more, until stop is called.
func (l *logger) listen(level int) (lines <-chan Line, stop func()) {
	x := &listener{level: level, lines: make(chan Line, mostWaiting)}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.listeners[x] = struct{}{}
	l.heard()
	return x.lines, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if _, ok := l.listeners[x]; ok {
			delete(l.listeners, x)
			close(x.lines)
			l.heard()
		}
	}
}

// heard is under mu.
func (l *logger) heard() {
	most := levelNothing
	for x := range l.listeners {
		most = min(most, x.level)
	}
	l.most.Store(int32(most))
}

func (l *logger) line(level int, parts []any) {
	written := int32(level) >= l.level.Load()
	if !written && int32(level) < l.most.Load() {
		return
	}
	text := strings.ReplaceAll(fmt.Sprint(parts...), "\n", "; ") // an error may have several lines
	now := time.Now()
	if written {
		s := levelNames[level] + " " + text + "\n"
		if l.timestamp.Load() {
			s = now.Format("2006-01-02 15:04:05 ") + s
		}
		_, _ = os.Stderr.WriteString(s)
	}
	if int32(level) < l.most.Load() {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	name := [...]string{"debug", "info", "warning", "error"}[level]
	for x := range l.listeners {
		if level >= x.level {
			select {
			case x.lines <- Line{name, text, now}:
			default: // whoever does not read loses lines, the core does not wait
			}
		}
	}
}

func (l *logger) debug(parts ...any) { l.line(levelDebug, parts) }
func (l *logger) info(parts ...any)  { l.line(levelInfo, parts) }
func (l *logger) warn(parts ...any)  { l.line(levelWarn, parts) }
func (l *logger) err(parts ...any)   { l.line(levelError, parts) }

// often is a warning that would fill the log: one with the same key is written once in a while, and says how many there were.
func (l *logger) often(key string, parts ...any) { l.repeat(levelWarn, key, parts) }

func (l *logger) repeat(level int, key string, parts []any) {
	l.mu.Lock()
	now := time.Now()
	x := l.last[key]
	if x != nil && now.Sub(x.at) <= oftenEvery {
		x.skipped++
		l.mu.Unlock()
		return
	}
	skipped := 0
	if x != nil {
		skipped = x.skipped
	}
	if len(l.last) > 200 {
		clear(l.last)
	}
	l.last[key] = &repeated{at: now}
	l.mu.Unlock()
	if skipped > 0 {
		parts = append(parts, " (and ", skipped, " times more since the last time)")
	}
	l.line(level, parts)
}

// ---------- past delays ----------

const mostDelays = 10

// delays are the last results of measuring, for the list of servers.
type delays struct {
	mu   sync.Mutex
	list map[string][]pastDelay
}

func (d *delays) add(id string, t time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.list == nil {
		d.list = map[string][]pastDelay{}
	}
	ms := t.Milliseconds()
	if t > 0 {
		ms = max(ms, 1)
	}
	list := append(d.list[id], pastDelay{time.Now(), ms})
	d.list[id] = list[max(0, len(list)-mostDelays):]
}

func (d *delays) of(id string) []pastDelay {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]pastDelay{}, d.list[id]...)
}
