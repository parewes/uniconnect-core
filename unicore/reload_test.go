package unicore

// Смена правил без перезапуска: всё на 127.0.0.1, TUN не участвует.

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/sagernet/sing-box/protocol/group"
)

// echoServer возвращает всё, что прислали.
func echoServer(t *testing.T, addr string) int {
	t.Helper()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// hop — «сервер VPN»: SOCKS5, который считает, сколько соединений через него прошло.
type hop struct {
	port int
	n    atomic.Int64
}

func newHop(t *testing.T) *hop {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	h := &hop{port: l.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go h.serve(c)
		}
	}()
	return h
}

func (h *hop) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	b := make([]byte, 262)
	if _, err := io.ReadFull(r, b[:2]); err != nil {
		return
	}
	if _, err := io.ReadFull(r, b[:b[1]]); err != nil {
		return
	}
	_, _ = c.Write([]byte{5, 0})
	if _, err := io.ReadFull(r, b[:4]); err != nil || b[1] != 1 {
		return
	}
	var host string
	switch b[3] {
	case 1:
		_, _ = io.ReadFull(r, b[:4])
		host = net.IP(b[:4]).String()
	case 3:
		_, _ = io.ReadFull(r, b[:1])
		n := int(b[0])
		_, _ = io.ReadFull(r, b[:n])
		host = "127.0.0.1" // имена в тестах — только свои
	default:
		return
	}
	if _, err := io.ReadFull(r, b[:2]); err != nil {
		return
	}
	to, err := net.Dial("tcp", net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(b[:2]))))
	if err != nil {
		return
	}
	defer to.Close()
	h.n.Add(1)
	_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	go func() { _, _ = io.Copy(to, r); _ = to.Close() }()
	_, _ = io.Copy(c, to)
}

type rig struct {
	t            *testing.T
	inst         *Instance
	in, api      int
	host         string // адрес входа
	a, b         *hop
	echo1, echo2 int
}

func newRig(t *testing.T) *rig {
	was := retireAfter
	retireAfter = time.Second
	t.Cleanup(func() { retireAfter = was })
	return &rig{t: t, host: "127.0.0.1", in: freePort(t), api: freePort(t), a: newHop(t), b: newHop(t),
		echo1: echoServer(t, "127.0.0.1:0"), echo2: echoServer(t, "127.0.0.1:0")}
}

func socksOut(tag string, port int) obj {
	return obj{"type": "socks", "tag": tag, "server": "127.0.0.1", "server_port": port}
}

func selectorOut(tag, def string, members ...string) obj {
	return obj{"type": "selector", "tag": tag, "outbounds": members, "default": def, "interrupt_exist_connections": true}
}

// config: всё — в «proxy» (сервер a), то, что в rules, — раньше.
func (r *rig) config(rules ...any) obj {
	return obj{
		"log": obj{"level": "error"},
		"dns": obj{"servers": []any{obj{"type": "hosts", "tag": "dns-local", "predefined": obj{"x.test": "127.0.0.1"}}}},
		"inbounds": []any{
			obj{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": r.in},
		},
		"outbounds": []any{
			socksOut("a", r.a.port), socksOut("b", r.b.port),
			selectorOut("proxy", "a", "a", "b"),
			obj{"type": "direct", "tag": "direct"},
			socksOut("tgws", r.b.port),
		},
		"route": obj{"rules": append([]any{obj{"action": "sniff", "timeout": "50ms"}}, rules...), "final": "proxy",
			"default_domain_resolver": "dns-local"},
		"experimental": obj{"clash_api": obj{"external_controller": fmt.Sprintf("127.0.0.1:%d", r.api), "secret": "s"}},
	}
}

func (r *rig) start(cfg obj) { r.inst = startCore(r.t, cfg) }

func (r *rig) reload(cfg obj) error {
	raw, _ := json.Marshal(cfg)
	return r.inst.Reload(raw)
}

func (r *rig) must(cfg obj) {
	r.t.Helper()
	if err := r.reload(cfg); err != nil {
		r.t.Fatalf("reload: %v", err)
	}
}

func (r *rig) dialAt(in int, host string, port int) (net.Conn, error) {
	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("%s:%d", r.host, in), nil, &net.Dialer{Timeout: 3 * time.Second})
	if err != nil {
		return nil, err
	}
	return d.Dial("tcp", net.JoinHostPort(host, fmt.Sprint(port)))
}

// open открывает соединение и убеждается, что оно живое.
func (r *rig) open(host string, port int, hello string) net.Conn {
	r.t.Helper()
	c, err := r.dialAt(r.in, host, port)
	if err != nil {
		r.t.Fatalf("dial %s:%d: %v", host, port, err)
	}
	r.t.Cleanup(func() { _ = c.Close() })
	if err := ping(c, hello); err != nil {
		r.t.Fatalf("echo %s:%d: %v", host, port, err)
	}
	return c
}

func ping(c net.Conn, s string) error {
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, s); err != nil {
		return err
	}
	b := make([]byte, len(s))
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if string(b) != s {
		return fmt.Errorf("got %q", b)
	}
	return nil
}

func (r *rig) alive(c net.Conn, what string) {
	r.t.Helper()
	if err := ping(c, "still here"); err != nil {
		r.t.Errorf("%s: соединение должно было уцелеть: %v", what, err)
	}
}

func (r *rig) dead(c net.Conn, what string) {
	r.t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || errors.As(err, &ne) && ne.Timeout() {
		r.t.Errorf("%s: соединение должно было закрыться (%v)", what, err)
	}
}

func portRule(port int, out string) obj {
	return obj{"port": port, "action": "route", "outbound": out}
}

const helloHTTP = "GET / HTTP/1.1\r\nHost: %s\r\n\r\n"

func TestReloadRules(t *testing.T) {
	r := newRig(t)
	tg := obj{"domain_suffix": []string{"tg.test"}, "action": "route", "outbound": "tgws"}
	r.start(r.config(tg))

	other := r.open("127.0.0.1", r.echo1, fmt.Sprintf(helloHTTP, "site.test"))
	telegram := r.open("127.0.0.1", r.echo1, fmt.Sprintf(helloHTTP, "web.tg.test"))
	quiet := r.open("127.0.0.1", r.echo2, "no name in here\n")
	if r.a.n.Load() != 2 || r.b.n.Load() != 1 {
		t.Fatalf("before: a=%d b=%d", r.a.n.Load(), r.b.n.Load())
	}

	// вход должен принимать соединения всё время, пока меняются правила
	stop, refused := make(chan struct{}), atomic.Int64{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", r.in), time.Second)
			if err != nil {
				refused.Add(1)
				continue
			}
			_ = c.Close()
			time.Sleep(time.Millisecond)
		}
	}()

	r.must(r.config()) // «выключили Telegram в Zapret»
	close(stop)
	wg.Wait()
	if n := refused.Load(); n != 0 {
		t.Errorf("вход не принимал соединения: %d раз", n)
	}
	r.dead(telegram, "Telegram")
	r.alive(other, "другой сайт")
	r.alive(quiet, "соединение без имени")
	a, b := r.a.n.Load(), r.b.n.Load()
	r.open("127.0.0.1", r.echo1, fmt.Sprintf(helloHTTP, "web.tg.test"))
	if r.a.n.Load() != a+1 || r.b.n.Load() != b {
		t.Errorf("после правки Telegram должен идти через VPN: a +%d, b +%d", r.a.n.Load()-a, r.b.n.Load()-b)
	}
	time.Sleep(retireAfter + 300*time.Millisecond) // старые правила закрыты
	r.alive(other, "другой сайт после уборки")

	r.must(r.config(tg)) // включили обратно
	r.alive(other, "другой сайт")
	b = r.b.n.Load()
	r.open("127.0.0.1", r.echo1, fmt.Sprintf(helloHTTP, "web.tg.test"))
	if r.b.n.Load() != b+1 {
		t.Error("Telegram должен снова идти своим путём")
	}
}

func TestReloadServers(t *testing.T) {
	r := newRig(t)
	r.start(r.config(portRule(r.echo2, "b")))
	viaA, viaB := r.open("127.0.0.1", r.echo1, "one"), r.open("127.0.0.1", r.echo2, "two")

	// в группу добавили сервер: сама группа новая, но соединение осталось на прежнем сервере
	c := newHop(t)
	cfg := r.config(portRule(r.echo2, "b"))
	outs := append(cfg["outbounds"].([]any), socksOut("c", c.port))
	outs[2] = selectorOut("proxy", "a", "a", "b", "c")
	cfg["outbounds"] = outs
	r.must(cfg)
	r.alive(viaA, "сервер a")
	r.alive(viaB, "сервер b")

	// и всё же смена сервера в группе его закрывает, как всегда
	o, _ := r.inst.Outbound("proxy")
	if !o.(*group.Selector).SelectOutbound("c") {
		t.Fatal("select c")
	}
	r.dead(viaA, "сменили сервер в группе")
	r.open("127.0.0.1", r.echo1, "three")
	if c.n.Load() != 1 {
		t.Error("новое соединение должно идти через c")
	}

	// выбор из конфига применяется и к группе, которую не пересоздавали
	outs[2] = selectorOut("proxy", "b", "a", "b", "c")
	r.must(cfg)
	n := r.b.n.Load()
	r.open("127.0.0.1", r.echo1, "four")
	if r.b.n.Load() != n+1 {
		t.Error("по конфигу выбран b")
	}

	// у сервера b сменился адрес
	d := newHop(t)
	outs[1] = socksOut("b", d.port)
	r.must(cfg)
	r.dead(viaB, "сервер b изменился")
	r.open("127.0.0.1", r.echo2, "five")
	if d.n.Load() != 1 {
		t.Error("новое соединение должно идти по новому адресу")
	}

	// серверы убрали совсем
	time.Sleep(retireAfter + 200*time.Millisecond)
	cfg["outbounds"] = []any{socksOut("a", r.a.port), selectorOut("proxy", "a", "a"), obj{"type": "direct", "tag": "direct"}}
	cfg["route"] = r.config()["route"]
	r.must(cfg)
	if _, ok := r.inst.Outbound("b"); ok {
		t.Error("b остался")
	}
	r.open("127.0.0.1", r.echo2, "six")
}

// Renew: подключения к серверам новые, хотя настройки те же, а то, что идёт напрямую, не тронуто.
func TestRenew(t *testing.T) {
	r := newRig(t)
	cfg := r.config(portRule(r.echo2, "direct"))
	r.start(cfg)
	via, direct := r.open("127.0.0.1", r.echo1, "one"), r.open("127.0.0.1", r.echo2, "two")
	r.must(cfg)
	r.alive(via, "обычная замена с тем же конфигом")
	raw, _ := json.Marshal(cfg)
	if err := r.inst.Renew(raw); err != nil {
		t.Fatal(err)
	}
	r.dead(via, "соединение к зависшему серверу")
	r.alive(direct, "напрямую")
	n := r.a.n.Load()
	r.open("127.0.0.1", r.echo1, "three")
	if r.a.n.Load() != n+1 {
		t.Error("после обновления сервер a не работает")
	}
}

func TestReloadRejects(t *testing.T) {
	r := newRig(t)
	r.start(r.config())
	c := r.open("127.0.0.1", r.echo1, "one")
	var restart *RestartError

	cfg := r.config(portRule(r.echo1, "nowhere"))
	if err := r.reload(cfg); err == nil || errors.As(err, &restart) {
		t.Errorf("неизвестный выход: %v", err)
	}
	cfg = r.config()
	cfg["outbounds"] = append(cfg["outbounds"].([]any), selectorOut("g", "", "nobody"))
	if err := r.reload(cfg); err == nil || errors.As(err, &restart) {
		t.Errorf("группа из несуществующего сервера: %v", err)
	}
	cfg = r.config()
	cfg["route"].(obj)["rule_set"] = []any{obj{"type": "local", "tag": "s", "format": "binary", "path": filepath.Join(t.TempDir(), "no.srs")}}
	if err := r.reload(cfg); err == nil || errors.As(err, &restart) {
		t.Errorf("нет файла списка: %v", err)
	}
	if err := r.inst.Reload([]byte("{")); err == nil {
		t.Error("битый JSON")
	}
	for name, change := range map[string]func(obj){
		"api": func(c obj) { c["experimental"].(obj)["clash_api"].(obj)["secret"] = "other" },
		"tun": func(c obj) {
			c["inbounds"] = append(c["inbounds"].([]any), obj{"type": "tun", "tag": "tun-in", "address": "172.19.0.1/30"})
		},
		"resolver": func(c obj) { delete(c["route"].(obj), "default_domain_resolver") },
		"mode": func(c obj) {
			c["route"].(obj)["rules"] = []any{obj{"clash_mode": "Fancy", "action": "route", "outbound": "direct"}}
		},
	} {
		cfg = r.config()
		change(cfg)
		if err := r.reload(cfg); !errors.As(err, &restart) {
			t.Errorf("%s: нужен RestartError, а не %v", name, err)
		}
	}
	r.alive(c, "после отказов")
	r.open("127.0.0.1", r.echo2, "two")
	r.must(r.config(portRule(r.echo2, "b"))) // и рабочая правка после них проходит
	r.alive(c, "после правки")
}

func TestReloadInbounds(t *testing.T) {
	r := newRig(t)
	r.start(r.config())
	c := r.open("127.0.0.1", r.echo1, "one")
	old, next := r.in, freePort(t)

	// порт занят: остаёмся на прежнем
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	r.in = busy.Addr().(*net.TCPAddr).Port
	if err := r.reload(r.config()); err == nil {
		t.Fatal("занятый порт должен быть ошибкой")
	}
	r.in = old
	r.alive(c, "порт занят")
	r.open("127.0.0.1", r.echo1, "two")

	r.in = next
	r.must(r.config())
	r.alive(c, "сменился порт")
	r.open("127.0.0.1", r.echo1, "three")
	if x, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", old), 300*time.Millisecond); err == nil {
		_ = x.Close()
		t.Error("прежний порт не закрыт")
	}

	// «доступ из локальной сети»: тот же порт, другой адрес
	cfg, other := r.config(), "0.0.0.0"
	if loopbackOnly {
		other = "127.0.0.2"
		r.host = other
	}
	cfg["inbounds"].([]any)[0].(obj)["listen"] = other
	r.must(cfg)
	r.alive(c, "другой адрес")
	r.open("127.0.0.1", r.echo1, "four")
	r.host = "127.0.0.1"
	r.must(r.config())
	r.open("127.0.0.1", r.echo1, "five")
}

func TestReloadDNS(t *testing.T) {
	r := newRig(t)
	at := func(ip string) obj {
		cfg := r.config(obj{"domain": []string{"x.test"}, "action": "route", "outbound": "direct"})
		cfg["dns"] = obj{"servers": []any{obj{"type": "hosts", "tag": "dns-local", "predefined": obj{"x.test": ip}}}}
		return cfg
	}
	l, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skip("127.0.0.2:", err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	r.start(at("127.0.0.3"))
	if c, err := r.dialAt(r.in, "x.test", port); err == nil && ping(c, "x") == nil {
		t.Fatal("по адресу 127.0.0.3 никого нет")
	}
	r.must(at("127.0.0.2")) // DNS сменился: и сам сервер, и всё, что на него опирается
	r.open("x.test", port, "hello")
}

func TestReloadRuleSet(t *testing.T) {
	r := newRig(t)
	file := func(name, domain string) string {
		p := filepath.Join(t.TempDir(), name)
		_ = os.WriteFile(p, []byte(`{"version":1,"rules":[{"domain_suffix":["`+domain+`"]}]}`), 0o600)
		return p
	}
	with := func(path string) obj {
		cfg := r.config(obj{"rule_set": []string{"s"}, "action": "route", "outbound": "b"})
		cfg["route"].(obj)["rule_set"] = []any{obj{"type": "local", "tag": "s", "format": "source", "path": path}}
		return cfg
	}
	r.start(with(file("one.json", "one.test")))
	one := r.open("127.0.0.1", r.echo1, fmt.Sprintf(helloHTTP, "a.one.test"))
	if r.b.n.Load() != 1 {
		t.Fatal("one.test — через b")
	}
	r.must(with(file("two.json", "two.test")))
	r.dead(one, "набор сменился")
	r.open("127.0.0.1", r.echo1, fmt.Sprintf(helloHTTP, "a.two.test"))
	if r.b.n.Load() != 2 {
		t.Error("two.test — через b")
	}
	time.Sleep(retireAfter + 300*time.Millisecond)
	r.open("127.0.0.1", r.echo1, fmt.Sprintf(helloHTTP, "b.two.test"))
	if r.b.n.Load() != 3 {
		t.Error("после уборки набор должен работать")
	}
}

func TestReloadUDP(t *testing.T) {
	r := newRig(t)
	e := newEnv(t)
	r.start(r.config(obj{"network": "udp", "action": "route", "outbound": "direct"}))
	send := udpLink(t, r.in, e.udpPort)
	if err := send("one"); err != nil {
		t.Fatal(err)
	}
	r.must(r.config(obj{"network": "udp", "action": "route", "outbound": "direct"}, portRule(r.echo2, "b")))
	if err := send("two"); err != nil {
		t.Errorf("UDP должен был уцелеть: %v", err)
	}
}

// Много правок подряд при живой нагрузке: ничего не падает, не течёт и не рвётся.
func TestReloadStress(t *testing.T) {
	r := newRig(t)
	retireAfter = 200 * time.Millisecond
	variants := []obj{r.config(), r.config(portRule(r.echo2, "b")), r.config(portRule(r.echo2, "direct")), r.config(portRule(r.echo2, "tgws"))}
	extra := r.config()
	extra["outbounds"] = append(extra["outbounds"].([]any), obj{"type": "urltest", "tag": "auto", "outbounds": []string{"a", "b"}, "url": fmt.Sprintf("http://127.0.0.1:%d/", r.echo1), "interval": "1m"})
	variants = append(variants, extra)
	r.start(variants[0])
	keep := r.open("127.0.0.1", r.echo1, "one")

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var bad atomic.Int64
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, err := r.dialAt(r.in, "127.0.0.1", r.echo1)
				if err != nil {
					bad.Add(1)
					continue
				}
				if ping(c, "load") != nil {
					bad.Add(1)
				}
				_ = c.Close()
			}
		}()
	}
	r.must(variants[1])
	time.Sleep(2 * retireAfter)
	before := runtime.NumGoroutine()
	for i := range 60 {
		r.must(variants[i%len(variants)])
		if err := ping(keep, "still here"); err != nil {
			t.Fatalf("правка %d оборвала чужое соединение: %v", i, err)
		}
	}
	close(stop)
	wg.Wait()
	if n := bad.Load(); n != 0 {
		t.Errorf("сорвалось соединений, которых правки не касались: %d", n)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+15 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+15 {
		b := make([]byte, 1<<20)
		b = b[:runtime.Stack(b, true)]
		t.Errorf("горутин было %d, стало %d\n%s", before, n, topStacks(string(b)))
	}
	r.must(variants[0])
	if err := r.inst.Close(); err != nil { // остановка сразу после правки
		t.Errorf("close: %v", err)
	}
	if err := r.reload(variants[0]); err == nil {
		t.Error("остановленное ядро не принимает конфиг")
	}
}

func topStacks(s string) string {
	count := map[string]int{}
	for _, g := range strings.Split(s, "\n\n") {
		lines := strings.Split(g, "\n")
		if len(lines) > 1 {
			count[lines[len(lines)-2]]++
		}
	}
	var out strings.Builder
	for k, n := range count {
		if n > 3 {
			fmt.Fprintf(&out, "%d × %s\n", n, k)
		}
	}
	return out.String()
}

// udpLink — одна и та же UDP-сессия через SOCKS5: каждый вызов шлёт пакет и ждёт эхо.
func udpLink(t *testing.T, in, port int) func(string) error {
	t.Helper()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", in))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	b := make([]byte, 64)
	_, _ = c.Write([]byte{5, 1, 0})
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	if _, err := io.ReadFull(c, b[:10]); err != nil || b[1] != 0 {
		t.Fatalf("udp associate: %v %v", err, b[:4])
	}
	u, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(binary.BigEndian.Uint16(b[8:10]))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = u.Close() })
	head := binary.BigEndian.AppendUint16([]byte{0, 0, 0, 1, 127, 0, 0, 1}, uint16(port))
	return func(s string) error {
		if _, err := u.Write(append(head[:len(head):len(head)], s...)); err != nil {
			return err
		}
		_ = u.SetReadDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 2048)
		n, err := u.Read(b)
		if err != nil {
			return err
		}
		if n < 10 || string(b[10:n]) != s {
			return fmt.Errorf("got %q", b[:n])
		}
		return nil
	}
}
