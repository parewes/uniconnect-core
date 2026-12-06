// Package unicore is UniConnect Core as a Go library: sing-box with the extra outbound types
// "xray" (Xray-core), "clash" (mihomo) and "dnstt" (DNS tunnel) in one process.
//
// The command line tool in the repository root is a thin wrapper around this package, and GUI shells
// (desktop, Android via gomobile) can embed the core in their own process instead of starting a second one:
//
//	inst, err := unicore.New(unicore.Options{Config: configJSON, Directory: dataDir})
//	if err != nil { ... }
//	if err := inst.Start(); err != nil { ... }
//	defer inst.Close()
package unicore

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"

	box "github.com/sagernet/sing-box"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/sagernet/sing-box/adapter"

	"github.com/parewes/uniconnect-core/balanceout"
	"github.com/parewes/uniconnect-core/clashout"
	"github.com/parewes/uniconnect-core/dnsttout"
	"github.com/parewes/uniconnect-core/unblock"
	"github.com/parewes/uniconnect-core/xrayout"
)

// CoreVersion is set by the linker (-X github.com/parewes/uniconnect-core/unicore.CoreVersion=...).
var CoreVersion = "dev"

// Options describe one core instance.
type Options struct {
	// Config is a sing-box JSON config; outbounds may also use the types "xray", "clash" and "dnstt".
	Config []byte
	// Directory is the base directory for relative paths (cache file, rule sets). Empty: current directory.
	Directory string
	// Memory tunes the Go runtime for a long-running core. The zero value means sensible defaults.
	Memory MemoryOptions
}

// Instance is a created core. It is safe to call Close more than once.
type Instance struct {
	box       *box.Box
	cancel    context.CancelFunc
	reclaimer *reclaimer
	closeOnce sync.Once
	closeErr  error
}

// Context returns a context with every inbound, outbound, endpoint, DNS transport and service type registered.
func Context(parent context.Context) context.Context {
	outbounds := include.OutboundRegistry()
	xrayout.Register(outbounds)
	clashout.Register(outbounds)
	dnsttout.Register(outbounds)
	unblock.RegisterOutbound(outbounds) // «Разблокировать сервер»: детур, который перекраивает первые пакеты
	balanceout.Register(outbounds)      // группа «balance»: все участники вместе, упавший выпадает
	return box.Context(parent, include.InboundRegistry(), outbounds, include.EndpointRegistry(),
		include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())
}

func parse(ctx context.Context, content []byte) (option.Options, error) {
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, content)
	if err != nil {
		return options, fmt.Errorf("decode config: %w", err)
	}
	return options, nil
}

// Check validates a config the same way New does, without starting anything.
func Check(config []byte) error {
	inst, err := New(Options{Config: config, Memory: MemoryOptions{Keep: true}})
	if err != nil {
		return err
	}
	return inst.Close()
}

// New parses the config and creates all inbounds and outbounds. Nothing listens until Start.
func New(o Options) (*Instance, error) {
	if len(o.Config) == 0 {
		return nil, errors.New("empty config")
	}
	o.Memory.apply()
	ctx := Context(context.Background())
	if o.Directory != "" {
		ctx = filemanager.WithDefault(ctx, o.Directory, "", 0, 0)
	}
	options, err := parse(ctx, o.Config)
	if err != nil {
		return nil, err
	}
	if err := prepareNaive(options); err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(service.ExtendContext(ctx))
	instance, err := box.New(box.Options{Context: runCtx, Options: options})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("create service: %w", err)
	}
	inst := &Instance{box: instance, cancel: cancel}
	if !o.Memory.NoReclaim && !o.Memory.Keep {
		inst.reclaimer = newReclaimer()
	}
	return inst, nil
}

// Start opens listeners, TUN and everything else.
func (i *Instance) Start() error {
	if err := i.box.Start(); err != nil {
		_ = i.Close()
		return fmt.Errorf("start service: %w", err)
	}
	// parsing a big subscription leaves a lot of garbage behind: give it back right away
	ReleaseMemory()
	if i.reclaimer != nil {
		i.reclaimer.start()
	}
	return nil
}

// Close stops the instance and releases its memory.
func (i *Instance) Close() error {
	i.closeOnce.Do(func() {
		if i.reclaimer != nil {
			i.reclaimer.stop()
		}
		i.cancel()
		i.closeErr = i.box.Close()
		ReleaseMemory()
	})
	return i.closeErr
}

// Outbound returns a started outbound by tag (used by the "probe" self-test).
func (i *Instance) Outbound(tag string) (adapter.Outbound, bool) {
	return i.box.Outbound().Outbound(tag)
}

// Version is a one-line description of the core and its engines.
func Version() string {
	return fmt.Sprintf("uniconnect-core %s (sing-box %s, %s, mihomo %s)", CoreVersion, C.Version, xrayout.Version(), clashout.Version())
}

// Environment is the Go runtime and target platform.
func Environment() string {
	return fmt.Sprintf("%s %s/%s", runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
