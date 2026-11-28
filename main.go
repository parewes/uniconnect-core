// uniconnect-core — одно ядро UniConnect: sing-box (TUN, правила, DNS, Hysteria v1/v2, TUIC, AnyTLS, WireGuard, …)
// и Xray-core (XHTTP, REALITY, балансировщики) в одном процессе. Командная строка как у sing-box:
//   uniconnect-core run -c config.json -D рабочая_папка
//   uniconnect-core check -c config.json -D рабочая_папка
//   uniconnect-core version
// Остановка: Ctrl+C, SIGTERM или закрытие stdin (--stop-on-stdin-close): Windows не умеет посылать сигналы,
// а при «убийстве» процесса адаптер TUN не успевает удалиться.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	runtimeDebug "runtime/debug"
	"syscall"
	"time"

	box "github.com/sagernet/sing-box"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/parewes/uniconnect-core/clashout"
	"github.com/parewes/uniconnect-core/xrayout"
)

var version = "dev"

func uniContext() context.Context {
	outbounds := include.OutboundRegistry()
	xrayout.Register(outbounds)
	clashout.Register(outbounds)
	return box.Context(context.Background(), include.InboundRegistry(), outbounds, include.EndpointRegistry(),
		include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: uniconnect-core run|check -c config.json [-D dir] [--stop-on-stdin-close] | version")
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	var cfgPath, dir string
	stdinStop := false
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
		case "--disable-color":
		default:
			usage()
		}
	}
	switch cmd {
	case "version":
		fmt.Printf("uniconnect-core %s (sing-box %s, %s, mihomo %s)\n", version, C.Version, xrayVersion(), mihomoVersion())
		fmt.Printf("Environment: %s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return
	case "check", "run":
	default:
		usage()
	}
	if cfgPath == "" {
		usage()
	}
	if dir != "" {
		_ = os.MkdirAll(dir, 0o755)
		if err := os.Chdir(dir); err != nil {
			fatal(err)
		}
	}
	ctx := uniContext()
	content, err := os.ReadFile(cfgPath)
	if err != nil {
		fatal(err)
	}
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, content)
	if err != nil {
		fatal(fmt.Errorf("decode config: %w", err))
	}
	runCtx, cancel := context.WithCancel(service.ExtendContext(ctx))
	instance, err := box.New(box.Options{Context: runCtx, Options: options})
	if err != nil {
		cancel()
		fatal(fmt.Errorf("create service: %w", err))
	}
	if cmd == "check" {
		_ = instance.Close()
		cancel()
		return
	}
	stop := make(chan struct{}, 1)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; stop <- struct{}{} }()
	if stdinStop {
		go func() { _, _ = io.Copy(io.Discard, os.Stdin); stop <- struct{}{} }()
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		cancel()
		fatal(fmt.Errorf("start service: %w", err))
	}
	runtimeDebug.FreeOSMemory()
	<-stop
	cancel()
	done := make(chan struct{})
	go func() { _ = instance.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(C.FatalStopTimeout):
		log.Error("uniconnect-core: остановка заняла слишком долго")
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "FATAL", err)
	os.Exit(1)
}
