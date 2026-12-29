<div align="center">

# UniConnect Core

**A VPN and proxy engine of its own, in Go.**
One program, one tunnel, one config — in three sizes.

[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)
[![Telegram](https://img.shields.io/badge/Telegram-uniconnect__app-26A5E4?logo=telegram&logoColor=white)](https://t.me/uniconnect_app)

[Profiles](#three-profiles) · [Command line](#command-line) · [Config](#config) · [Library](#library) · [Build](#build) · [Русский](#русский)

</div>

---

UniConnect Core reads a config, opens a tunnel interface and local proxies, decides where every connection goes, answers DNS,
keeps servers and groups, and tells an application about all of that over HTTP. It is the engine of
[UniConnect](https://github.com/parewes/UniConnect) for Windows and of UniConnect for OpenWrt, and it works on its own: no
application is needed.

Up to version 2.0 it was three engines (sing-box, Xray-core, mihomo) in one file. **Since 2.1.0 none of them is inside**: the
protocols, transports, tunnel, routing, DNS and the module against blocking are written here. The three are only the servers that
the core is tested with ([interop/](interop), a module of its own that is not part of the program).

## Three profiles

| | Lite | Lite Adaptive | Full |
|---|---|---|---|
| For | routers, small machines | UniConnect Desktop, everyday use | rare and office protocols |
| VLESS (Vision, REALITY, XHTTP, Encryption), VMess, Trojan, Shadowsocks, Hysteria 2, TUIC, WireGuard, AmneziaWG, AnyTLS, NaiveProxy, TrustTunnel, SSH, SOCKS5, HTTP | yes | yes | yes |
| Tunnel, routing by site, address and program, DNS profiles, groups, measuring, API | yes | yes | yes |
| Services that open without a server (`adaptive`), DNS tunnel dnstt | — | yes | yes |
| OpenVPN, OpenConnect, IKEv2/IPsec, L2TP/IPsec, Hysteria 1, Snell, ShadowsocksR, Mieru, Sudoku, gost relay, restls | — | — | yes |

What a profile does not have is not in its file at all. A server that needs another profile is an error that says so. The whole
registry with what each entry was tested with: [docs/PROTOCOLS.md](docs/PROTOCOLS.md) or `uniconnect-core protocols --all`.
PPTP is left out on purpose: its cryptography is broken.

Sizes, memory and speed: [docs/MEASUREMENTS.md](docs/MEASUREMENTS.md).

## Command line

```
uniconnect-core run -c config.json [-D dir] [--stop-on-stdin-close] [--memory-limit MiB] [--gc-percent N] [--no-reclaim]
uniconnect-core check -c config.json
uniconnect-core protocols [--all]
uniconnect-core engines -c config.json
uniconnect-core services
uniconnect-core explain -c config.json --domain claude.ai --app "C:\Program Files\…\chrome.exe"
uniconnect-core measure -c config.json --tags nl,us
uniconnect-core import -c requests.json
uniconnect-core probe -c config.json --tags nl --url https://example.com/
uniconnect-core adapt -c config.json
uniconnect-core version
```

* `explain` says where a connection would go and why, and who would be asked for the address. Nothing is dialed.
* `import` turns links, subscriptions and `.ovpn` files into servers.
* `measure` tells the delay to the server, through it, and of the handshake apart.
* `--stop-on-stdin-close` stops the core when its stdin closes: that is how a child process is stopped cleanly in Windows. With it
  the core also takes `reload`, `renew` and `adaptive` from stdin; elsewhere SIGHUP reads the config again. The tunnel stays.

A tunnel needs an administrator in Windows and root in Linux. Proxies need neither.

## Config

Two kinds are understood:

* **version 3**, the own one: it says what is wanted ("Claude goes through this server and has this DNS") and leaves the order of the
  rules to the core. [docs/FORMAT3.md](docs/FORMAT3.md)
* **the one of UniConnect Desktop**: the syntax of sing-box for inbounds, DNS, rules and groups, with servers written as in sing-box,
  Xray or Clash. A field that the core does not know is an error or a warning, never silence.

```json
{
  "version": 3,
  "inbounds": [{ "type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 10808 }],
  "servers": [{ "id": "nl", "protocol": "vless", "address": "nl.example.com", "port": 443, "uuid": "…", "flow": "xtls-rprx-vision",
    "tls": { "sni": "www.example.com", "fingerprint": "chrome", "reality": { "key": "…", "short_id": "ab" } } }],
  "services": [{ "id": "claude", "route": "nl", "dns": "cloudflare" }],
  "rules": [{ "domain": "bank.example", "route": "direct" }],
  "default": "nl"
}
```

If the server of a rule does not work, the connection fails. It does not go past the VPN in silence, and neither does its DNS question.

## Library

```go
import "github.com/parewes/uniconnect-core/v2/native"

core, err := native.New(native.Options{Config: config, Dir: dataDir})
if err != nil {
    return err // the config is wrong: nothing was started
}
if err := core.Start(); err != nil {
    return err // a port is busy, no rights for a tunnel…
}
defer core.Close()
```

[docs/SDK.md](docs/SDK.md) — the Go API · [docs/API.md](docs/API.md) — HTTP and stdin, for programs in any language.

## Build

Go 1.27 is all that is needed; there is no cgo.

```bash
scripts/build.sh dist windows/amd64 linux/arm64   # three profiles of each, and SHA256SUMS
go build -tags lite ./cmd/uniconnect-core         # or one: lite, full, no tag is Lite Adaptive
go test ./native ./uni/... ./unblock ./subscription ./cmd/...
```

The same commit gives the same bytes: the script fixes the version of Go, and GitHub Actions builds the programs for Windows x64 and Linux
ARM64 twice and compares.
`scripts/audit.sh` stops the build if an engine of somebody else is in a program.
What the core consists of and why: [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md). How it is made:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). What is tested and what is not: [docs/STATUS.md](docs/STATUS.md).

## License

[GPL-3.0](LICENSE). Whose work the engine is built on: [NOTICE](NOTICE). UniConnect Core is not connected with the authors of
sing-box, Xray-core, mihomo or of any protocol it speaks.

---

## Русский

**UniConnect Core** — собственное ядро VPN и прокси на Go: одна программа, один туннель, один конфиг. Оно работает в
[UniConnect](https://github.com/parewes/UniConnect) для Windows и в UniConnect для OpenWrt, а может и само по себе.

До версии 2.0 внутри были три чужих движка: sing-box, Xray-core и mihomo. **С версии 2.1.0 их там нет.** Они остались только в
тестах — как серверы, с которыми ядро проверяется.

* **Core Lite** — для роутеров: популярные протоколы, туннель, маршруты, DNS, группы.
* **Core Lite Adaptive** — для UniConnect Desktop: то же и модуль, с которым сервисы открываются без сервера.
* **Core Full** — ещё OpenVPN, OpenConnect, IKEv2, L2TP/IPsec и редкие протоколы.

Документы: [протоколы](docs/PROTOCOLS.md) · [конфиг](docs/FORMAT3.md) · [API](docs/API.md) · [Go SDK](docs/SDK.md) ·
[устройство](docs/ARCHITECTURE.md) · [что проверено](docs/STATUS.md) · [замеры](docs/MEASUREMENTS.md) ·
[чужой код](docs/DEPENDENCIES.md) · [изменения](CHANGELOG.md).

Новости проекта — в Telegram: [@uniconnect_app](https://t.me/uniconnect_app).
