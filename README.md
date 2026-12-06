# UniConnect Core

One core for UniConnect: **sing-box + Xray-core + mihomo (Clash.Meta)** in a single process, plus OpenVPN, OpenConnect,
NaiveProxy and a DNS tunnel. Standalone project: works on its own (servers, routers, scripts, your own clients), can be
embedded as a Go library, and is the core of the [UniConnect](https://github.com/parewes/UniConnect) app.

**Download:** [latest release](https://github.com/parewes/uniconnect-core/releases/latest).

[Русский ниже](#русский)

## What's inside

The config is a normal **sing-box config** with three extra outbound types:

* **`"type": "xray"`** — Xray-core inside: XHTTP, REALITY, Vision, mKCP, XDRIVE, MASQUE, VLESS Encryption and balancers
  from JSON subscriptions (fields `outbounds`, `balancer`, `observatory` / `burstObservatory`, `log_level`;
  the old `vnext` / `servers` format is converted automatically; `"allowInsecure": true`, which new Xray refuses,
  is turned into a pinned certificate fetched once before the start).
* **`"type": "clash"`** — a mihomo proxy taken as is from a Clash subscription (`"proxy": { name, type, server, … }`):
  AmneziaWG, SSR, Snell, Mieru, Sudoku, TrustTunnel, ShadowQUIC, MASQUE, Tailscale, ZeroTier, EasyTier and others.
* **`"type": "dnstt"`** — a tunnel through DNS queries (DoH, DoT or plain UDP DNS) for networks where only DNS passes.
* **`"type": "unblock"`** — a detour that reshapes the first packets of a TCP connection to the server (split SNI,
  small TLS records, slow start) for providers that block servers by their first packets; `uniconnect-core probe`
  tests every profile and prints JSON.
* **`"type": "balance"`** — a group where **all members carry traffic together**: connections are spread over the
  live members (rendezvous hash by destination, so one site stays on one member; or `"strategy": "round-robin"`),
  a member that stops answering or fails to open a connection drops out at once and its sites move to the others.
  Liveness uses the same URL-test history as `urltest` (`url`, `interval`, `idle_timeout`). It is a plain outbound
  for the router (not a Clash group), so the choice is made per connection.

`uniconnect-core protocols` prints every protocol of the build as JSON. In short:

| Engine | Protocols |
|---|---|
| sing-box | VLESS (REALITY, Vision), VMess, Trojan, Shadowsocks (AEAD, 2022), ShadowTLS, AnyTLS, Snell v4/v6, Hysteria v1/v2, TUIC v5, WireGuard, **OpenVPN**, **OpenConnect (AnyConnect)**, **NaiveProxy** (Windows), SSH, Tor, SOCKS, HTTP |
| Xray | VLESS (XHTTP, REALITY, Vision, ML-KEM encryption), VMess, Trojan, Shadowsocks, WireGuard, Hysteria 2, MASQUE; transports TCP, mKCP, WS, gRPC, HTTPUpgrade, XHTTP, XDRIVE |
| mihomo | SS (+obfs, v2ray-plugin, shadow-tls, restls, kcptun…), SSR, VMess, VLESS, Trojan, Snell v1–v6, Hysteria v1/v2, TUIC v4/v5, WireGuard/AmneziaWG 2.0, SSH, Mieru, AnyTLS, Sudoku, MASQUE, TrustTunnel, ShadowQUIC, OpenVPN, Tailscale, ZeroTier, EasyTier, gost relay |
| UniConnect | dnstt (DNS tunnel), unblock (first-packet shaping), balance (group: all members together) |

Not included on purpose: IKEv2/IPsec, L2TP, PPTP, SSTP and SoftEther need their own system network adapter
(the core keeps everything in one TUN), PPTP is also broken cryptographically.

Every protocol is tested against a real server on each release: `unicore/e2e_test.go` starts sing-box and Xray servers
and dnstt-server, then downloads data over TCP and bounces UDP through each client (43 cases).

Xray and mihomo sockets are bound to the real network adapter (like `auto_detect_interface` in sing-box), so there are no loops in TUN mode.
For IP-level protocols (WireGuard/AmneziaWG, OpenVPN, MASQUE) domains are resolved by the sing-box DNS.

## Memory

The core tunes the Go runtime for a program that runs all day: GC target 50 %, a soft memory limit
(a quarter of the RAM, 32–256 MiB) and an idle reclaimer that gives memory back to the system once traffic stops
(Go itself would keep the peak for minutes). `GOGC` / `GOMEMLIMIT` and `experimental.debug` in the config win over these defaults.

Private memory (Linux x64, local test, downloads through every engine, then 8 parallel at ~1.2 GB/s; average of two runs):

| | v1.0.0 | now |
|---|---|---|
| idle, 4 servers | 8.1 MiB | 8.3 MiB |
| idle, 300 servers | 11.3 MiB | 11.2 MiB |
| peak under load | 36.4 MiB | 28.0 MiB |
| 30 s after the load | 36.2 MiB | 12.7 MiB |

Speed is the same within the noise of the test.

## Usage

```
uniconnect-core run -c config.json [-D working_dir] [--stop-on-stdin-close] [--memory-limit MiB] [--gc-percent N] [--no-reclaim]
uniconnect-core check -c config.json [-D working_dir]
uniconnect-core protocols
uniconnect-core version
```

```json
{
  "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 10808 }],
  "outbounds": [
    { "type": "xray", "tag": "proxy", "outbounds": [{ "protocol": "vless", "settings": { "address": "example.com", "port": 443, "id": "UUID", "encryption": "none" },
      "streamSettings": { "network": "xhttp", "security": "reality", "realitySettings": { "serverName": "www.google.com", "publicKey": "KEY", "shortId": "ab", "fingerprint": "chrome" }, "xhttpSettings": { "path": "/" } } }] },
    { "type": "clash", "tag": "awg", "proxy": { "name": "awg", "type": "wireguard", "server": "1.2.3.4", "port": 51820, "ip": "10.8.0.2",
      "private-key": "…", "public-key": "…", "udp": true, "amnezia-wg-option": { "jc": 4, "jmin": 40, "jmax": 70, "s1": 0, "s2": 0, "h1": 1, "h2": 2, "h3": 3, "h4": 4 } } },
    { "type": "direct", "tag": "direct" }
  ],
  "route": { "final": "proxy" }
}
```

**DNS tunnel.** The dnstt server forwards every stream to one upstream (a SOCKS5, Shadowsocks or SSH server next to it),
so `dnstt` is a transport: use it as `detour` of the outbound that talks to that upstream.

```json
{ "type": "dnstt", "tag": "dns-tunnel", "domain": "t.example.com", "public_key": "<64 hex>", "resolver": "https://dns.google/dns-query" },
{ "type": "socks", "tag": "via-dns", "server": "127.0.0.1", "server_port": 1080, "detour": "dns-tunnel" }
```

`resolver`: `https://…/dns-query` (DoH), `tls://host:853` (DoT) or `udp://host:53`. Expect tens of KB/s over public resolvers.

**NaiveProxy** (Windows): `libcronet.dll` (Chromium network stack) is embedded compressed and unpacked to the user cache
folder only when a config has a `naive` outbound; a `libcronet.dll` next to the exe wins.

`--stop-on-stdin-close` stops the core cleanly when its stdin is closed (on Windows the TUN adapter is removed in time).

## As a Go library

```go
import "github.com/parewes/uniconnect-core/unicore"

inst, err := unicore.New(unicore.Options{Config: configJSON, Directory: dataDir})
if err != nil { /* bad config */ }
if err := inst.Start(); err != nil { /* port busy, no TUN rights… */ }
defer inst.Close()
```

A GUI written in Go can run the core in its own process instead of a second one. `unicore.Check`, `unicore.Protocols`,
`unicore.Version` and `unicore.ReleaseMemory` are there too.

## Files in a release

| System | File |
|---|---|
| Windows x64 | `uniconnect-core-windows-amd64.exe` |
| Linux x64 / ARM64 | `uniconnect-core-linux-amd64`, `uniconnect-core-linux-arm64` |
| Linux ARMv7 (Raspberry Pi, many routers) | `uniconnect-core-linux-armv7` |
| macOS Apple Silicon / Intel | `uniconnect-core-macos-arm64`, `uniconnect-core-macos-intel` |
| OpenWrt MIPS (softfloat) | `uniconnect-core-openwrt-mipsle`, `uniconnect-core-openwrt-mips` |

On Linux, macOS and OpenWrt run `chmod +x` first. The binary is large (~100–115 MB, three cores inside): routers need free space
on USB storage or extroot. On OpenWrt choose `mipsle` for most MediaTek/Atheros/Qualcomm MIPS routers, `mips` for big-endian ones
(check with `opkg print-architecture`), `armv7`/`arm64` for ARM routers.

## Build and test

Go 1.27+:

```bash
git clone https://github.com/parewes/uniconnect-core && cd uniconnect-core
go build -trimpath -tags "$(cat BUILD_TAGS)" -ldflags "$(cat BUILD_LDFLAGS)" -o uniconnect-core .
go test -tags "$(cat BUILD_TAGS)" -ldflags=-checklinkname=0 ./...      # every protocol end to end
```

Windows with NaiveProxy:

```bash
go run ./internal/gencronet -goos windows -goarch amd64 -out unicore/libcronet_windows_amd64.dll.gz
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -tags "$(cat BUILD_TAGS),with_naive_outbound,with_purego" -ldflags "$(cat BUILD_LDFLAGS)" -o uniconnect-core.exe .
```

Targets: `GOOS=windows GOARCH=amd64`, `linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`,
`linux/arm` with `GOARM=7`, `linux/mipsle` and `linux/mips` with `GOMIPS=softfloat`. Always `CGO_ENABLED=0`.
GitHub Actions runs the protocol tests and builds all of them for every tag like `v1.0.0`.

## License

UniConnect Core links [sing-box](https://github.com/SagerNet/sing-box), [Xray-core](https://github.com/XTLS/Xray-core) and
[mihomo](https://github.com/MetaCubeX/mihomo); they are licensed under GPL-3.0, so the core binary is distributed under GPL-3.0 as well.
The DNS tunnel transport is adapted from [dnstt](https://www.bamsoftware.com/software/dnstt/) (public domain).

---

## Русский

**UniConnect Core** — одно ядро: **sing-box + Xray + mihomo (Clash)** в одном процессе, плюс OpenVPN, OpenConnect,
NaiveProxy и DNS-туннель. Работает само по себе (серверы, роутеры, скрипты), подключается как Go-библиотека
и служит ядром программы [UniConnect](https://github.com/parewes/UniConnect).

* sing-box держит TUN, правила, DNS и свои протоколы (VLESS, Hysteria2, TUIC, AnyTLS, WireGuard, OpenVPN, OpenConnect, NaiveProxy…);
* `"type": "xray"` — Xray внутри: XHTTP, REALITY, mKCP, XDRIVE, MASQUE, балансировщики из JSON-подписок; `allowInsecure`
  из старых подписок превращается в закреплённый сертификат сервера (новый Xray этот ключ не принимает);
* `"type": "clash"` — прокси mihomo из Clash-подписки как есть: AmneziaWG, SSR, Snell, Mieru, Sudoku, TrustTunnel, OpenVPN и др.;
* `"type": "dnstt"` — туннель через DNS (DoH, DoT, UDP) для сетей, где проходит только DNS; ставится как `detour`.

Полный список протоколов сборки: `uniconnect-core protocols`. Каждый протокол перед релизом проверяется с настоящим сервером
(`unicore/e2e_test.go`, 43 проверки TCP и UDP).

Память: цель GC 50 %, мягкий предел (четверть ОЗУ, 32–256 МиБ) и возврат памяти системе, как только трафик утих.
После нагрузки ядро держит ~13 МиБ вместо 36 МиБ в v1.0.0, пик ниже на 23 %, скорость та же. Настройки: `--memory-limit`, `--gc-percent`,
`--no-reclaim`, а также `GOGC` / `GOMEMLIMIT`.

Запуск: `uniconnect-core run -c config.json` (формат конфига — sing-box плюс типы выше, пример выше).
На Linux, macOS и OpenWrt сначала `chmod +x`. Ядро большое (~100–115 МБ): на роутере нужна флешка или extroot.
Для большинства MIPS-роутеров OpenWrt (MediaTek, Atheros, Qualcomm) — файл `openwrt-mipsle`, для big-endian — `openwrt-mips`
(проверить: `opkg print-architecture`), для ARM-роутеров — `linux-armv7` или `linux-arm64`.

Сборка (Go 1.27+): `go build -trimpath -tags "$(cat BUILD_TAGS)" -ldflags "$(cat BUILD_LDFLAGS)" -o uniconnect-core .`
Тесты всех протоколов: `go test -tags "$(cat BUILD_TAGS)" -ldflags=-checklinkname=0 ./...`
