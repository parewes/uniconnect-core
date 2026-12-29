// uniconnect-core is UniConnect Core as a program. It works on its own: a config is all that it needs. Which of the three
// profiles it is (Lite, Lite Adaptive, Full) was decided when it was built.
//
// Stop: Ctrl+C, SIGTERM or the end of stdin (--stop-on-stdin-close): Windows cannot send signals to a child, and a killed
// process does not take its network card away in time.
//
// Another config without stopping: SIGHUP reads the file again (not in Windows); with --stop-on-stdin-close the program around
// writes "reload <id> <absolute path>" to stdin and gets one line: "@reload <id> ok", "@reload <id> restart <what>" (this change
// needs a new start, nothing has been changed) or "@reload <id> error <message>" (nothing has been changed either). "renew <id>
// <path>" does the same and opens all connections to servers anew. "adaptive <id>" gives "@adaptive <id> <JSON>", "adaptive <id>
// <service>" looks for a way for the service first.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/parewes/uniconnect-core/v2/native"
	"github.com/parewes/uniconnect-core/v2/subscription"
	"github.com/parewes/uniconnect-core/v2/uni/route"
)

const usage = `UniConnect Core

  uniconnect-core run -c CONFIG [-D DIR] [--stop-on-stdin-close] [--memory-limit MiB] [--gc-percent N] [--no-reclaim]
  uniconnect-core check -c CONFIG [-D DIR]
  uniconnect-core version
  uniconnect-core protocols [--all]              what this build speaks, JSON; --all: what the other profiles have too
  uniconnect-core import -c REQUESTS [--all]     [{"id": "a", "text": "vless://…", "many": false}] -> servers, JSON
  uniconnect-core engines -c CONFIG              the servers of a config, and why some cannot be used
  uniconnect-core services                       the services that rules can name
  uniconnect-core explain -c CONFIG [--domain NAME] [--ip ADDRESS] [--port N] [--network tcp|udp] [--protocol tls] [--app PATH] [--source ADDRESS]
  uniconnect-core measure -c CONFIG --tags a,b [--url URL] [--count N] [--timeout 8s]
  uniconnect-core probe -c CONFIG --tags a,b --url URL [--big URL] [--timeout 8s] [--parallel 3]
  uniconnect-core adapt -c CONFIG [-D DIR]       looks for a way for every service of "adaptive"; needs an administrator`

type arguments struct {
	config, dir, tags, url, big   string
	domain, ip, network, protocol string
	app, source                   string
	port                          uint
	memory                        native.MemoryOptions
	stdinStop, all                bool
	timeout                       time.Duration
	parallel, count               int
}

func arguments_(list []string) (a arguments) {
	f := flag.NewFlagSet("uniconnect-core", flag.ExitOnError)
	f.Usage = func() { fmt.Fprintln(os.Stderr, usage) }
	for _, name := range []string{"c", "config"} {
		f.StringVar(&a.config, name, "", "")
	}
	for _, name := range []string{"D", "directory"} {
		f.StringVar(&a.dir, name, "", "")
	}
	f.BoolVar(&a.stdinStop, "stop-on-stdin-close", false, "")
	f.BoolVar(&a.all, "all", false, "")
	f.Bool("disable-color", true, "")
	old := f.Bool("old-engines", false, "")
	f.IntVar(&a.memory.LimitMiB, "memory-limit", 0, "")
	f.IntVar(&a.memory.GCPercent, "gc-percent", 0, "")
	f.BoolVar(&a.memory.NoReclaim, "no-reclaim", false, "")
	f.StringVar(&a.tags, "tags", "", "")
	f.StringVar(&a.url, "url", "", "")
	f.StringVar(&a.big, "big", "", "")
	f.DurationVar(&a.timeout, "timeout", 8*time.Second, "")
	f.IntVar(&a.parallel, "parallel", 3, "")
	f.IntVar(&a.count, "count", 0, "")
	f.StringVar(&a.domain, "domain", "", "")
	f.StringVar(&a.ip, "ip", "", "")
	f.UintVar(&a.port, "port", 443, "")
	f.StringVar(&a.network, "network", "tcp", "")
	f.StringVar(&a.protocol, "protocol", "", "")
	f.StringVar(&a.app, "app", "", "")
	f.StringVar(&a.source, "source", "", "")
	_ = f.Parse(list) // ends the program by itself
	if *old {
		fail(errors.New("there are no other engines in this core"))
	}
	if f.NArg() > 0 {
		fail(fmt.Errorf("unknown argument %q\n\n%s", f.Arg(0), usage))
	}
	return
}

func main() {
	if len(os.Args) < 2 {
		fail(errors.New(usage))
	}
	command, a := os.Args[1], arguments_(os.Args[2:])
	switch command {
	case "version":
		fmt.Println(native.Version())
		fmt.Println("Environment:", native.Environment())
		return
	case "protocols":
		show(native.Protocols(a.all))
		return
	case "services":
		show(route.Builtin())
		return
	case "check", "run", "engines", "explain", "import", "probe", "measure", "adapt":
	default:
		fail(errors.New(usage))
	}
	if a.config == "" {
		fail(errors.New(usage))
	}
	path, err := filepath.Abs(a.config)
	if err != nil {
		fail(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		fail(err)
	}
	if command == "import" {
		answers, err := subscription.ImportAll(content)
		if err != nil {
			fail(err)
		}
		if !a.all {
			for i := range answers {
				answers[i].OnlyUsable()
			}
		}
		show(answers)
		return
	}
	dir := ""
	if a.dir != "" { // paths in the config may be relative to it
		if dir, err = filepath.Abs(a.dir); err != nil {
			fail(err)
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fail(err)
		}
		if err := os.Chdir(dir); err != nil {
			fail(err)
		}
	}
	options := native.Options{Config: content, Memory: a.memory, Dir: dir}
	if command == "run" {
		if err := run(path, options, a.stdinStop); err != nil {
			fail(err)
		}
		return
	}
	options.Memory.Keep = true
	core, err := native.New(options)
	if err != nil {
		fail(err)
	}
	defer core.Close()
	switch command {
	case "check":
		for _, w := range core.Status().Warnings {
			fmt.Fprintln(os.Stderr, "WARN", w)
		}
	case "engines":
		show(core.Engines())
	case "explain":
		asked := route.Conn{Domain: a.domain, Network: a.network, Port: uint16(a.port), Protocol: a.protocol, Path: a.app}
		if a.ip != "" {
			if asked.IP, err = netip.ParseAddr(a.ip); err != nil {
				fail(err)
			}
		}
		if a.source != "" {
			if asked.Source, err = netip.ParseAddr(a.source); err != nil {
				fail(err)
			}
		}
		answer, err := core.Explain(asked)
		if err != nil {
			fail(err)
		}
		show(answer)
	case "measure":
		if a.tags == "" {
			fail(errors.New(usage))
		}
		var list []*native.Measured
		for _, way := range strings.Split(a.tags, ",") {
			m, err := core.Measure(context.Background(), way, a.url, a.count, a.timeout)
			if err != nil {
				m = &native.Measured{Way: way, Error: err.Error()}
			}
			list = append(list, m)
		}
		show(list)
	case "probe":
		if a.tags == "" || a.url == "" {
			fail(errors.New(usage))
		}
		_ = json.NewEncoder(os.Stdout).Encode(probe(core, a))
	case "adapt":
		if err := core.Start(); err != nil {
			fail(err)
		}
		for core.Adapting() {
			time.Sleep(200 * time.Millisecond)
		}
		show(core.Adaptive())
	}
}

func run(path string, options native.Options, stdinStop bool) error {
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, append([]os.Signal{os.Interrupt, syscall.SIGTERM}, again...)...)
	core, err := native.New(options)
	if err != nil {
		return err
	}
	ended := make(chan struct{})
	if stdinStop { // before the start: it may take seconds, and somebody may change their mind
		go func() {
			serve(os.Stdin, os.Stdout, core)
			close(ended)
		}()
	}
	if err := core.Start(); err != nil {
		return err
	}
	for {
		select {
		case <-ended:
			return stop(core)
		case s := <-signals:
			if !isAgain(s) {
				return stop(core)
			}
			content, err := os.ReadFile(path)
			if err == nil {
				err = core.Reload(content)
			}
			var restart *native.RestartError
			switch {
			case err == nil:
				fmt.Fprintln(os.Stderr, "INFO the new configuration is in force")
			case errors.As(err, &restart):
				// The same process begins anew. If it ended instead, procd would wait before the next start.
				fmt.Fprintln(os.Stderr, "INFO starting anew, this cannot change on the fly:", restart.What)
				if err := stop(core); err != nil {
					fmt.Fprintln(os.Stderr, "WARN", err)
				}
				return beginAnew()
			default:
				fmt.Fprintln(os.Stderr, "ERROR the configuration before goes on, the new one is wrong:", err)
			}
		}
	}
}

func stop(core *native.Core) error {
	done := make(chan error, 1)
	go func() { done <- core.Close() }()
	select {
	case err := <-done:
		return err
	case <-time.After(8 * time.Second): // procd waits for ten
		return errors.New("stopping took too long")
	}
}

// serve does what the program around writes, until it closes the pipe. Unknown lines are ignored.
func serve(in io.Reader, out io.Writer, core *native.Core) {
	r := bufio.NewReader(in)
	var mu sync.Mutex
	say := func(format string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		_, _ = fmt.Fprintf(out, format, a...)
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		name, rest, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
		id, what, _ := strings.Cut(rest, " ")
		switch name {
		case "reload", "renew":
			change := core.Reload
			if name == "renew" {
				change = core.Renew
			}
			content, err := os.ReadFile(what)
			if err == nil {
				err = change(content)
			}
			answer := "ok"
			var restart *native.RestartError
			switch {
			case errors.As(err, &restart):
				answer = "restart " + restart.What
			case err != nil:
				answer = "error " + err.Error()
			}
			say("@reload %s %s\n", id, strings.Join(strings.Fields(answer), " "))
		case "adaptive":
			go func() {
				status := core.Adaptive()
				if what != "" {
					if err := core.Adapt(context.Background(), what); err != nil {
						b, _ := json.Marshal(map[string]any{"error": err.Error(), "status": status})
						say("@adaptive %s %s\n", id, b)
						return
					}
					status = core.Adaptive()
				}
				b, _ := json.Marshal(status)
				say("@adaptive %s %s\n", id, b)
			}()
		}
	}
}

func show(v any) {
	e := json.NewEncoder(os.Stdout)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "FATAL", err)
	os.Exit(1)
}
