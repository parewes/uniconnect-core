// uniconnect-core — one core for UniConnect: sing-box (TUN, rules, DNS, Hysteria v1/v2, TUIC, AnyTLS,
// WireGuard, OpenVPN, OpenConnect, NaiveProxy…), Xray-core ("type": "xray") and mihomo ("type": "clash")
// in one process. The core itself lives in the unicore package; this is the command line:
//
//	uniconnect-core run -c config.json [-D dir] [--stop-on-stdin-close] [--memory-limit MiB] [--gc-percent N]
//	uniconnect-core check -c config.json [-D dir]
//	uniconnect-core version
//	uniconnect-core protocols
//	uniconnect-core probe -c config.json --tags a,b --url URL [--big URL] [--timeout 8s] [--parallel 3]
//
// Stop: Ctrl+C, SIGTERM or closing stdin (--stop-on-stdin-close): Windows cannot send signals to a child,
// and a killed process does not remove its TUN adapter in time.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"

	"github.com/parewes/uniconnect-core/v2/unicore"
)

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  uniconnect-core run -c config.json [-D dir] [--stop-on-stdin-close] [--memory-limit MiB] [--gc-percent N] [--no-reclaim]
  uniconnect-core check -c config.json [-D dir]
  uniconnect-core version
  uniconnect-core protocols        (JSON list of every client protocol in this build)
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
	stdinStop := false
	var mem unicore.MemoryOptions
	var pa probeArgs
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
	case "check", "run":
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
	if cmd == "probe" { // short-lived: no memory reclaimer, no TUN in the config
		mem.Keep = true
	}
	instance, err := unicore.New(unicore.Options{Config: content, Memory: mem})
	if err != nil {
		fatal(err)
	}
	if cmd == "probe" {
		if err := instance.Start(); err != nil {
			fatal(err)
		}
		runProbe(instance, pa)
		_ = instance.Close()
		return
	}
	stop := make(chan struct{}, 2)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; stop <- struct{}{} }()
	if stdinStop {
		go func() { _, _ = io.Copy(io.Discard, os.Stdin); stop <- struct{}{} }()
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

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "FATAL", err)
	os.Exit(1)
}
