// Package unicore is UniConnect Core: one engine for proxy clients. It runs the protocols of
// sing-box, Xray-core and mihomo side by side in one process and one TUN, configured by one JSON
// document (the sing-box format plus the outbound types "xray", "clash" and "dnstt"). Servers that the engine of
// our own (package uni) has been tested with run on it, whatever type they have in the config.
//
//	inst, err := unicore.New(unicore.Options{Config: configJSON, Directory: dataDir})
//	if err != nil { ... }        // the config is wrong
//	if err := inst.Start(); err != nil { ... }
//	defer inst.Close()
//
// Build with the tags from BUILD_TAGS and -ldflags=-checklinkname=0 (see the README).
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

	"github.com/parewes/uniconnect-core/v2/interop/balanceout"
	"github.com/parewes/uniconnect-core/v2/interop/clashout"
	"github.com/parewes/uniconnect-core/v2/interop/dnsttout"
	"github.com/parewes/uniconnect-core/v2/interop/policyout"
	"github.com/parewes/uniconnect-core/v2/interop/unblockout"
	"github.com/parewes/uniconnect-core/v2/interop/uniout"
	"github.com/parewes/uniconnect-core/v2/interop/xrayout"
)

// CoreVersion is set by the linker (-X github.com/parewes/uniconnect-core/v2/unicore.CoreVersion=...).
var CoreVersion = "dev"

// Options describe one core instance.
type Options struct {
	// Config is a sing-box JSON config; outbounds may also use the types "xray", "clash" and "dnstt". With "version": 3 it is
	// a config of UniConnect itself: servers, services, rules and DNS profiles, see docs/FORMAT3.md.
	Config []byte
	// Directory is the base directory for relative paths (cache file, rule sets). Empty: current directory.
	Directory string
	// Memory tunes the Go runtime for a long-running core. The zero value means sensible defaults.
	Memory MemoryOptions
	// OldEngines keeps every server on sing-box, Xray and mihomo: the way back if the new engine fails somewhere.
	OldEngines bool
}

// Instance is a created core. It is safe to call Close more than once.
type Instance struct {
	box       *box.Box
	cancel    context.CancelFunc
	reclaimer *reclaimer
	closeOnce sync.Once
	closeErr  error
	reload    *reloader // смена правил без перезапуска, см. reload.go
	engines   *uniout.Registry
	guard     *policyout.Guard // обход блокировок: один на всё время работы, переживает смену правил
}

// Context returns a context with every inbound, outbound, endpoint, DNS transport and service type registered.
func Context(parent context.Context) context.Context {
	ctx, _ := coreContext(parent, false)
	return ctx
}

func coreContext(parent context.Context, oldEngines bool) (context.Context, *uniout.Registry) {
	outbounds := include.OutboundRegistry()
	xrayout.Register(outbounds)
	clashout.Register(outbounds)
	dnsttout.Register(outbounds)
	unblockout.RegisterOutbound(outbounds) // «Разблокировать сервер»: детур, который перекраивает первые пакеты
	uniout.RegisterNative(outbounds)       // серверы формата UniConnect
	policyout.Register(outbounds)          // правила и DNS конфига версии 3
	balanceout.Register(outbounds)         // группа «balance»: все участники вместе, упавший выпадает
	engines := uniout.NewRegistry(outbounds, oldEngines)
	transports := include.DNSTransportRegistry()
	policyout.RegisterTransport(transports)
	return box.Context(parent, include.InboundRegistry(), engines, include.EndpointRegistry(),
		transports, include.ServiceRegistry(), include.CertificateProviderRegistry()), engines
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
	ctx, engines := coreContext(context.Background(), o.OldEngines)
	if o.Directory != "" {
		ctx = filemanager.WithDefault(ctx, o.Directory, "", 0, 0)
	}
	p, err := newPlan(ctx, o.Config)
	if err != nil {
		return nil, err
	}
	if err := prepareNaive(p.options); err != nil {
		return nil, err
	}
	l := newLive()
	guard := policyout.NewGuard()
	runCtx, cancel := context.WithCancel(liveContext(ctx, l))
	service.MustRegisterPtr(runCtx, guard)
	instance, err := box.New(box.Options{Context: runCtx, Options: p.options})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("create service: %w", err)
	}
	if p.policy {
		if l.trackers, err = takeTrackers(l.router.get()); err != nil {
			cancel()
			_ = instance.Close()
			return nil, fmt.Errorf("create service: %w", err)
		}
	}
	first, err := l.firstView(p)
	if err != nil {
		cancel()
		_ = instance.Close()
		return nil, fmt.Errorf("create service: %w", err)
	}
	l.view.Store(first)
	inst := &Instance{box: instance, cancel: cancel, reload: newReloader(runCtx, l, p, instance.LogFactory()), engines: engines, guard: guard}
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
	i.reload.begin()
	i.guard.Use(i.policyOf())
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
		i.guard.Close()
		i.cancel()
		i.reload.stop()
		i.closeErr = i.box.Close()
		i.reload.finish()
		ReleaseMemory()
	})
	return i.closeErr
}

// Outbound returns a started outbound by tag (used by the "probe" self-test).
func (i *Instance) Outbound(tag string) (adapter.Outbound, bool) {
	o, ok := i.reload.live.view.Load().byTag[tag]
	return o, ok
}

// ServerEngine says which engine a server runs on.
type ServerEngine struct {
	Tag    string `json:"tag"`
	Type   string `json:"type"`
	Engine string `json:"engine"`        // uniconnect | sing-box | xray | mihomo
	Why    string `json:"why,omitempty"` // why not on ours, if ours knows this type
}

// Engines lists the servers of the running config in their order, without groups and direct outbounds.
func (i *Instance) Engines() []ServerEngine {
	var out []ServerEngine
	v := i.reload.live.view.Load()
	add := func(o adapter.Outbound) {
		e := ServerEngine{Tag: o.Tag(), Type: o.Type(), Engine: "sing-box"}
		if _, group := o.(adapter.OutboundGroup); group || isGroup(e.Type) || e.Type == C.TypeDirect || e.Type == C.TypeBlock || e.Type == policyout.Type {
			return
		}
		if x, ours := o.(*uniout.Outbound); ours {
			e.Engine, e.Why = "uniconnect", x.Note()
		} else {
			switch e.Type {
			case xrayout.Type:
				e.Engine = "xray"
			case clashout.Type:
				e.Engine = "mihomo"
			case "dnstt", "unblock":
				e.Engine = "uniconnect"
			}
			e.Why = i.engines.Why(e.Tag)
		}
		out = append(out, e)
	}
	for _, e := range v.endpoints {
		add(e)
	}
	for _, o := range v.outbounds {
		add(o)
	}
	return out
}

// Version is a one-line description of the core and its engines.
func Version() string {
	return fmt.Sprintf("uniconnect-core %s (sing-box %s, %s, mihomo %s)", CoreVersion, C.Version, xrayout.Version(), clashout.Version())
}

// Environment is the Go runtime and target platform.
func Environment() string {
	return fmt.Sprintf("%s %s/%s", runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
