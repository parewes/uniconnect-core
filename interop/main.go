// uniconnect-core — one core for UniConnect: sing-box (TUN, rules, DNS, Hysteria v1/v2, TUIC, AnyTLS,
// WireGuard, OpenVPN, OpenConnect, NaiveProxy…), Xray-core ("type": "xray") and mihomo ("type": "clash")
// in one process. The core itself lives in the unicore package; this is the command line:
//
//	uniconnect-core run -c config.json [-D dir] [--stop-on-stdin-close] [--memory-limit MiB] [--gc-percent N] [--old-engines]
//	uniconnect-core check -c config.json [-D dir]
//	uniconnect-core version
//	uniconnect-core protocols
//	uniconnect-core engines -c config.json [-D dir]
//	uniconnect-core services
//	uniconnect-core explain -c config.json [-D dir] [--domain claude.ai] [--ip 1.2.3.4] [--port 443] [--network tcp] [--app PATH]
//	uniconnect-core adapt -c config.json [-D dir]
//	uniconnect-core probe -c config.json --tags a,b --url URL [--big URL] [--timeout 8s] [--parallel 3]
//
// Servers run on the engine of our own (package uni) if it has been tested with everything they use, otherwise on
// sing-box, Xray or mihomo. "engines" shows which is which, --old-engines keeps all of them on the old ones.
//
// Stop: Ctrl+C, SIGTERM or closing stdin (--stop-on-stdin-close): Windows cannot send signals to a child,
// and a killed process does not remove its TUN adapter in time.
//
// Live reload (--stop-on-stdin-close only): the parent writes "reload <id> <absolute path>" to stdin and gets one line
// on stdout: "@reload <id> ok", "@reload <id> restart <what>" (this change needs a new start; the running config is
// untouched) or "@reload <id> error <message>" (bad config; the running config is untouched). "renew <id> <path>" does
// the same and also reconnects to every server, changed or not. "adaptive <id>" gives "@adaptive <id> <JSON>": how the services
// of "adaptive" are got through; "adaptive <id> <service>" looks for a way for the service first, which takes a while: other
// commands are served meanwhile.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"

	"github.com/parewes/uniconnect-core/v2/interop/policyout"
	"github.com/parewes/uniconnect-core/v2/uni/adaptive"
	"github.com/parewes/uniconnect-core/v2/uni/route"
	"github.com/parewes/uniconnect-core/v2/interop/unicore"
)

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  uniconnect-core run -c config.json [-D dir] [--stop-on-stdin-close] [--memory-limit MiB] [--gc-percent N] [--no-reclaim] [--old-engines]
  uniconnect-core check -c config.json [-D dir]
  uniconnect-core version
  uniconnect-core protocols        (JSON list of every client protocol in this build)
  uniconnect-core engines -c config.json [-D dir]
                                   (JSON list of the servers: which engine each one runs on and why)
  uniconnect-core services         (JSON list of the services that rules can name: claude, steam, …)
  uniconnect-core explain -c config.json [-D dir] [--domain NAME] [--ip ADDRESS] [--port N] [--network tcp|udp] [--protocol tls] [--app PATH]
                                   (config of version 3: where such a connection goes, why, and who is asked for its address)
  uniconnect-core adapt -c config.json [-D dir]
                                   (config of version 3: finds a way for every service of "adaptive", JSON result; needs an administrator)
  uniconnect-core probe -c config.json --tags a,b --url URL [--big URL] [--timeout 8s] [--parallel 3]
                                   (unblock self-test: JSON result per outbound tag)`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	var cfgPath, dir string
	stdinStop, oldEngines := false, false
	var mem unicore.MemoryOptions
	var pa probeArgs
	asked := route.Conn{Network: "tcp", Port: 443}
	intArg := func(i *int) int {
		*i++
		if *i >= len(os.Args) {
			usage()
		}
		n, err := strconv.Atoi(os.Args[*i])
		if err != nil {
			usage()
		}
		return n
	}
	for i := 2; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "-c", "--config":
			i++
			if i < len(os.Args) {
				cfgPath = os.Args[i]
			}
		case "-D", "--directory":
			i++
			if i < len(os.Args) {
				dir = os.Args[i]
			}
		case "--stop-on-stdin-close":
			stdinStop = true
		case "--old-engines":
			oldEngines = true
		case "--memory-limit":
			mem.LimitMiB = intArg(&i)
		case "--gc-percent":
			mem.GCPercent = intArg(&i)
		case "--no-reclaim":
			mem.NoReclaim = true
		case "--tags", "--url", "--big", "--timeout", "--parallel":
			flag := os.Args[i]
			i++
			if i >= len(os.Args) {
				usage()
			}
			v := os.Args[i]
			switch flag {
			case "--tags":
				pa.tags = strings.Split(v, ",")
			case "--url":
				pa.url = v
			case "--big":
				pa.big = v
			case "--timeout":
				d, err := time.ParseDuration(v)
				if err != nil {
					usage()
				}
				pa.timeout = d
			case "--parallel":
				n, err := strconv.Atoi(v)
				if err != nil {
					usage()
				}
				pa.parallel = n
			}
		case "--domain", "--ip", "--port", "--network", "--protocol", "--app":
			flag := os.Args[i]
			i++
			if i >= len(os.Args) {
				usage()
			}
			if err := describe(&asked, flag, os.Args[i]); err != nil {
				fatal(err)
			}
		case "--disable-color":
		default:
			usage()
		}
	}
	switch cmd {
	case "protocols":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(unicore.Protocols())
		return
	case "version":
		fmt.Println(unicore.Version())
		fmt.Println("Environment:", unicore.Environment())
		return
	case "services":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(route.Builtin())
		return
	case "check", "run", "engines", "explain", "adapt":
	case "probe":
		if len(pa.tags) == 0 || pa.url == "" {
			usage()
		}
	default:
		usage()
	}
	if cfgPath == "" {
		usage()
	}
	content, err := os.ReadFile(cfgPath)
	if err != nil {
		fatal(err)
	}
	if dir != "" {
		// Xray and mihomo look for their files (geoip.dat…) relative to the current directory
		_ = os.MkdirAll(dir, 0o755)
		if err := os.Chdir(dir); err != nil {
			fatal(err)
		}
	}
	if cmd == "check" {
		if err := unicore.Check(content); err != nil {
			fatal(err)
		}
		return
	}
	if cmd == "probe" || cmd == "engines" || cmd == "explain" || cmd == "adapt" { // short-lived: no memory reclaimer, no TUN in the config
		mem.Keep = true
	}
	instance, err := unicore.New(unicore.Options{Config: content, Memory: mem, OldEngines: oldEngines})
	if err != nil {
		fatal(err)
	}
	if cmd == "engines" || cmd == "explain" { // nothing is started
		var answer any = instance.Engines()
		if cmd == "explain" {
			if answer, err = instance.Explain(asked); err != nil {
				fatal(err)
			}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(answer)
		_ = instance.Close()
		return
	}
	if cmd == "probe" || cmd == "adapt" {
		if err := instance.Start(); err != nil {
			fatal(err)
		}
		if cmd == "adapt" {
			runAdapt(instance)
		} else {
			runProbe(instance, pa)
		}
		_ = instance.Close()
		return
	}
	stop := make(chan struct{}, 2)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; stop <- struct{}{} }()
	if stdinStop {
		go func() {
			serveCommands(os.Stdin, os.Stdout, map[string]func([]byte) error{"reload": instance.Reload, "renew": instance.Renew}, instance)
			stop <- struct{}{}
		}()
	}
	if err := instance.Start(); err != nil {
		fatal(err)
	}
	<-stop
	done := make(chan struct{})
	go func() { _ = instance.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(C.FatalStopTimeout):
		log.Error("uniconnect-core: stopping took too long")
	}
}

// describe takes one flag of "explain".
func describe(c *route.Conn, flag, v string) (err error) {
	switch flag {
	case "--domain":
		c.Domain = v
	case "--ip":
		c.IP, err = netip.ParseAddr(v)
	case "--port":
		var n uint64
		n, err = strconv.ParseUint(v, 10, 16)
		c.Port = uint16(n)
	case "--network":
		c.Network = v
	case "--protocol":
		c.Protocol = v
	case "--app":
		c.Path = v
	}
	return
}

// throughCore is the part of the core that gets services through without a server.
type throughCore interface {
	Adaptive() policyout.AdaptiveStatus
	Adapt(ctx context.Context, service string) error
}

// runAdapt waits until the core has looked for a way for every service and prints what it has found.
func runAdapt(core throughCore) {
	for slices.ContainsFunc(core.Adaptive().Services, func(s adaptive.Status) bool { return s.Searching || s.At.IsZero() }) {
		time.Sleep(200 * time.Millisecond)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(core.Adaptive())
}

// serveCommands reads commands line by line until the parent closes the pipe. Unknown lines are ignored.
func serveCommands(in io.Reader, out io.Writer, commands map[string]func([]byte) error, services throughCore) {
	r := bufio.NewReader(in)
	var mu sync.Mutex
	say := func(format string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		_, _ = fmt.Fprintf(out, format, a...)
	}
	for {
		line, err := r.ReadString('\n')
		name, rest, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
		if run := commands[name]; err == nil && run != nil {
			id, path, _ := strings.Cut(rest, " ")
			content, err := os.ReadFile(path)
			if err == nil {
				err = run(content)
			}
			answer := "ok"
			var restart *unicore.RestartError
			switch {
			case errors.As(err, &restart):
				answer = "restart " + restart.What
			case err != nil:
				answer = "error " + err.Error()
			}
			say("@reload %s %s\n", id, strings.Join(strings.Fields(answer), " "))
		}
		if name == "adaptive" && err == nil && services != nil {
			id, service, _ := strings.Cut(rest, " ")
			go func() {
				var failed string
				if service != "" {
					if err := services.Adapt(context.Background(), service); err != nil {
						failed = err.Error()
					}
				}
				b, _ := json.Marshal(struct {
					policyout.AdaptiveStatus
					Error string `json:"error,omitempty"`
				}{services.Adaptive(), failed})
				say("@adaptive %s %s\n", id, b)
			}()
		}
		if err != nil {
			return
		}
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "FATAL", err)
	os.Exit(1)
}
