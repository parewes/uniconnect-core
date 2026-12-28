<div align="center">

# UniConnect Core

**One engine for proxy clients.**
A Go library that runs the protocols of sing-box, Xray and mihomo side by side —
one process, one TUN, one config.

[![Release](https://img.shields.io/github/v/release/parewes/uniconnect-core?label=release)](https://github.com/parewes/uniconnect-core/releases/latest)
[![Tests](https://github.com/parewes/uniconnect-core/actions/workflows/test.yml/badge.svg)](https://github.com/parewes/uniconnect-core/actions/workflows/test.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/parewes/uniconnect-core/v2/unicore.svg)](https://pkg.go.dev/github.com/parewes/uniconnect-core/v2/unicore)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)
[![Telegram](https://img.shields.io/badge/Telegram-uniconnect__app-26A5E4?logo=telegram&logoColor=white)](https://t.me/uniconnect_app)

[Library](#use-it-as-a-library) · [Protocols](#protocols) · [Config](#config) · [Command line](#command-line) · [Русский](#русский)

</div>

---

Proxy clients usually pick one engine and live with its gaps: XHTTP lives in Xray, AmneziaWG in mihomo,
TUN and routing in sing-box. Running two engines means two processes, a chain between them and twice the memory.

UniConnect Core links all three into one engine with one API. A subscription with VLESS XHTTP, AmneziaWG and
Hysteria 2 servers runs in the same process, behind the same rules and the same TUN. It is the engine of the
[UniConnect](https://github.com/parewes/UniConnect) app, and you can embed it in your own client, run it on a
server or a router, or script it from the command line.

| | |
|---|---|
| **One engine** | 40+ protocols and transports from three projects behind one `New → Start → Close` API |
| **Light** | ~8 MiB of private memory idle, back to ~13 MiB right after heavy traffic |
| **Tested** | every protocol of every engine checked against a real server, TCP and UDP, before each release |
| **Everywhere** | Windows, Linux, macOS, OpenWrt on MIPS and ARM routers |

## Use it as a library

```bash
go get github.com/parewes/uniconnect-core/v2@latest
```

```go
import "github.com/parewes/uniconnect-core/v2/unicore"

inst, err := unicore.New(unicore.Options{
    Config:    configJSON, // see Config below
    Directory: dataDir,    // cache file, rule sets
})
if err != nil {
    return err // the config is wrong: nothing was started
}
if err := inst.Start(); err != nil {
    return err // port busy, no rights for TUN…
}
defer inst.Close()
```

| API | |
|---|---|
| `New(Options) (*Instance, error)` | parse the config and create everything; nothing listens yet |
| `(*Instance).Start() / Close()` | start listeners and TUN / stop and give the memory back |
| `Check(config []byte) error` | validate a config without starting it |
| `Protocols() []Protocol` | every protocol in this build, with its engine and config type |
| `MemoryOptions` | soft memory limit, GC target, idle reclaimer (defaults are sensible) |
| `ReleaseMemory()` | return all free memory to the system now |
| `Context(ctx)` | a context with every type registered, for tools built on the sing-box API |
| `Version()` | versions of the core and its engines |

Build with the tags from [`BUILD_TAGS`](BUILD_TAGS) and `-ldflags=-checklinkname=0`:

```bash
go build -tags "$(cat BUILD_TAGS)" -ldflags "-checklinkname=0" ./...
```

## Protocols

`uniconnect-core protocols` prints the full list of a build as JSON. Pick the engine that has what a server needs —
they can be mixed freely in one config.

| Config type | Engine | Protocols and transports |
|---|---|---|
| sing-box types | sing-box | VLESS (REALITY, Vision), VMess, Trojan, Shadowsocks (AEAD, 2022), ShadowTLS, AnyTLS, Snell v4/v6, Hysteria v1/v2, TUIC v5, WireGuard, **OpenVPN**, **OpenConnect / AnyConnect**, **NaiveProxy** (with Chrome's network code in the Windows build, our own client elsewhere), SSH, Tor, SOCKS, HTTP |
| `"xray"` | Xray-core | VLESS (XHTTP, REALITY, Vision, ML-KEM encryption), VMess, Trojan, Shadowsocks, WireGuard, Hysteria 2, MASQUE · TCP, mKCP, WebSocket, gRPC, HTTPUpgrade, XHTTP, XDRIVE · balancers from 3x-ui / Remnawave / Marzban JSON |
| `"clash"` | mihomo | Shadowsocks (+obfs, v2ray-plugin, shadow-tls, restls, kcptun), SSR, VMess, VLESS, Trojan, Snell v1–v6, Hysteria v1/v2, TUIC v4/v5, WireGuard / **AmneziaWG 2.0**, SSH, Mieru, AnyTLS, Sudoku, MASQUE, TrustTunnel, ShadowQUIC, OpenVPN, Tailscale, ZeroTier, EasyTier, gost relay |
| `"dnstt"` | UniConnect | DNS tunnel over DoH, DoT or plain DNS — for networks where only DNS gets through |
| `"unblock"` | UniConnect | detour that reshapes the first packets of a TCP connection to the server (split SNI, small TLS records, slow start); `uniconnect-core probe` tests the profiles |
| `"balance"` | UniConnect | group where all members carry traffic together; a member that stops answering drops out |

Left out on purpose: IKEv2/IPsec, L2TP, PPTP, SSTP and SoftEther need a system network adapter of their own
(the core keeps everything in one TUN); PPTP is also broken cryptographically.

## Config

A config is a [sing-box config](https://sing-box.sagernet.org/configuration/) — inbounds, TUN, DNS, rules,
groups — with three more outbound types.

**`xray`** — Xray outbounds as they come from a JSON subscription (`outbounds`, `balancer`, `observatory`,
`log_level`). The old `vnext`/`servers` layout is converted automatically; `"allowInsecure": true`, which new Xray
refuses, becomes a certificate pinned once before the start.

```json
{ "type": "xray", "tag": "nl-xhttp", "outbounds": [{ "protocol": "vless",
  "settings": { "address": "nl.example.com", "port": 443, "id": "UUID", "encryption": "none" },
  "streamSettings": { "network": "xhttp", "security": "reality", "xhttpSettings": { "path": "/" },
    "realitySettings": { "serverName": "www.google.com", "publicKey": "KEY", "shortId": "ab", "fingerprint": "chrome" } } }] }
```

**`clash`** — one proxy from a Clash / mihomo subscription, as is.

```json
{ "type": "clash", "tag": "fi-awg", "proxy": { "name": "fi-awg", "type": "wireguard", "server": "1.2.3.4", "port": 51820,
  "ip": "10.8.0.2", "private-key": "…", "public-key": "…", "udp": true,
  "amnezia-wg-option": { "jc": 4, "jmin": 40, "jmax": 70, "s1": 0, "s2": 0, "h1": 1, "h2": 2, "h3": 3, "h4": 4 } } }
```

**`dnstt`** — a transport: the dnstt server forwards every stream to one upstream (SOCKS5, Shadowsocks or SSH next
to it), so put it as `detour` of the outbound that talks to that upstream. Expect tens of KB/s.

```json
{ "type": "dnstt", "tag": "dns-tunnel", "domain": "t.example.com", "public_key": "<64 hex>", "resolver": "https://dns.google/dns-query" },
{ "type": "socks", "tag": "via-dns", "server": "127.0.0.1", "server_port": 1080, "detour": "dns-tunnel" }
```

Xray and mihomo sockets are bound to the real network adapter, so nothing loops back into the TUN; for IP-level
protocols (WireGuard, AmneziaWG, OpenVPN, MASQUE) server names are resolved by the sing-box DNS.

## Memory

Defaults made for a program that runs all day: GC target 50 %, a soft limit of a quarter of the RAM (32–256 MiB),
and a reclaimer that gives memory back as soon as traffic stops — Go alone would hold the peak for minutes.
`MemoryOptions`, `GOGC` / `GOMEMLIMIT` and `experimental.debug` in the config override them.

| Private memory (Linux x64) | v1 | v2 |
|---|---|---|
| idle, 4 servers | 8.1 MiB | 8.3 MiB |
| idle, 300 servers | 11.3 MiB | 11.2 MiB |
| peak, 8 downloads at ~1.2 GB/s | 36.4 MiB | 28.0 MiB |
| 30 s after the load | 36.2 MiB | 12.7 MiB |

## Command line

Ready binaries for every platform are in [Releases](https://github.com/parewes/uniconnect-core/releases/latest).

```
uniconnect-core run -c config.json [-D dir] [--stop-on-stdin-close] [--memory-limit MiB] [--gc-percent N] [--no-reclaim] [--old-engines]
uniconnect-core check -c config.json
uniconnect-core protocols
uniconnect-core engines -c config.json
uniconnect-core services
uniconnect-core explain -c config.json --domain claude.ai
uniconnect-core adapt -c config.json
uniconnect-core version
```

`--stop-on-stdin-close` stops the core cleanly when its stdin closes — the way to stop a child process on Windows
so the TUN adapter is removed in time.

A server runs on the engine of UniConnect itself (package `uni`) if everything it uses has been tested there, otherwise
on sing-box, Xray or mihomo. `engines` shows which server runs on what and why; `--old-engines` keeps all of them on the
old ones. What has been tested: [docs/STATUS.md](docs/STATUS.md).

A config with `"version": 3` says what is wanted (`claude` goes through this server and has this DNS) and leaves the order of the
rules to the core; `explain` says where a connection would go and why, `services` lists what rules can name. Its
section `adaptive` gets chosen services through boxes that block them by name, without a server: the core finds a way by itself and
remembers it for every network (Windows with the driver WinDivert, Linux; needs an administrator). The format:
[docs/FORMAT3.md](docs/FORMAT3.md) (in Russian).

| System | File |
|---|---|
| Windows x64 (with NaiveProxy) | `uniconnect-core-windows-amd64.exe` |
| Linux x64 / ARM64 / ARMv7 | `uniconnect-core-linux-amd64`, `-linux-arm64`, `-linux-armv7` |
| macOS Apple Silicon / Intel | `uniconnect-core-macos-arm64`, `-macos-intel` |
| OpenWrt MIPS, softfloat | `uniconnect-core-openwrt-mipsle`, `-openwrt-mips` |

On Linux, macOS and OpenWrt run `chmod +x` first. A binary is ~100–115 MB: on a router use USB storage or extroot;
`opkg print-architecture` tells `mipsle` from `mips`.

## Build and test

```bash
git clone https://github.com/parewes/uniconnect-core && cd uniconnect-core
go build -trimpath -tags "$(cat BUILD_TAGS)" -ldflags "$(cat BUILD_LDFLAGS)" -o uniconnect-core .
go test -tags "$(cat BUILD_TAGS)" -ldflags=-checklinkname=0 ./...
```

The tests in [`unicore/e2e_test.go`](unicore/e2e_test.go) start sing-box and Xray servers and dnstt-server inside the
test, then download data over TCP and bounce UDP through every client — 43 cases. GitHub Actions runs them before
building a release.

Windows with NaiveProxy (the Chromium network library is embedded and unpacked on first use):

```bash
go run ./internal/gencronet -goos windows -goarch amd64 -out unicore/libcronet_windows_amd64.dll.gz
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -tags "$(cat BUILD_TAGS),with_naive_outbound,with_purego" -ldflags "$(cat BUILD_LDFLAGS)" -o uniconnect-core.exe .
```

## Credits and license

UniConnect Core is an independent project built on [sing-box](https://github.com/SagerNet/sing-box),
[Xray-core](https://github.com/XTLS/Xray-core) and [mihomo](https://github.com/MetaCubeX/mihomo) — thanks to their
authors; it is not affiliated with them. The DNS tunnel is adapted from [dnstt](https://www.bamsoftware.com/software/dnstt/)
(public domain). Licensed under [GPL-3.0](LICENSE), like the projects it links.

---

## Русский

**UniConnect Core** — Go-библиотека: один движок для клиентов, в котором протоколы sing-box, Xray и mihomo
работают вместе — один процесс, один TUN, один конфиг. Это ядро программы [UniConnect](https://github.com/parewes/UniConnect);
его можно встроить в свой клиент или запускать отдельно на ПК, сервере и роутере.

* **Подключение:** `go get github.com/parewes/uniconnect-core/v2@latest`, пакет `unicore`: `New → Start → Close`.
* **Протоколы:** всё из sing-box, Xray (XHTTP, REALITY, mKCP, XDRIVE) и mihomo (AmneziaWG 2.0, SSR, Mieru, Sudoku,
  TrustTunnel…), плюс OpenVPN, OpenConnect, NaiveProxy и DNS-туннель `dnstt`. Список: `uniconnect-core protocols`.
* **Память:** в простое ~8 МиБ, сразу после нагрузки ~13 МиБ (в v1 — 36 МиБ).
* **Проверка:** перед каждым релизом все протоколы гоняются через настоящие серверы, TCP и UDP (43 проверки).
* **Готовые файлы:** [Releases](https://github.com/parewes/uniconnect-core/releases/latest) — Windows, Linux, macOS, OpenWrt.
  Запуск: `uniconnect-core run -c config.json`. На Linux, macOS и OpenWrt сначала `chmod +x`.

Новости проекта — в Telegram: [@uniconnect_app](https://t.me/uniconnect_app).
