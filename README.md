<h1 align="center">UniConnect Core</h1>

<p align="center"><b>A VPN and proxy engine of its own, in Go.</b> One program, one tunnel, one config — in three sizes.</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/core-dark.jpg">
    <img src="docs/images/core-light.jpg" alt="UniConnect Core: Lite, Lite Adaptive and Full" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/parewes/uniconnect-core/releases/latest"><img src="https://img.shields.io/github/v/release/parewes/uniconnect-core?style=flat-square&color=7c8cff&label=release" alt="release"></a>
  <a href="https://github.com/parewes/uniconnect-core/actions/workflows/native.yml"><img src="https://img.shields.io/github/actions/workflow/status/parewes/uniconnect-core/native.yml?branch=main&style=flat-square&label=tests" alt="tests"></a>
  <img src="https://img.shields.io/badge/Go-1.27-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27">
  <img src="https://img.shields.io/badge/cgo-none-34d399?style=flat-square" alt="no cgo">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-94a3b8?style=flat-square" alt="GPL-3.0"></a>
  <a href="https://t.me/uniconnect_app"><img src="https://img.shields.io/badge/Telegram-uniconnect__app-26A5E4?style=flat-square&logo=telegram&logoColor=white" alt="Telegram"></a>
</p>

<p align="center">
  <a href="#-whats-new-in-21">What's new</a> · <a href="#-three-profiles">Profiles</a> · <a href="#-download">Download</a> · <a href="#-quick-start">Quick start</a> · <a href="#-library">Library</a> · <a href="#-documents">Documents</a> · <a href="#русский">Русский</a>
</p>

---

UniConnect Core reads a config, opens a tunnel interface and local proxies, decides where every connection goes, answers DNS, keeps servers
and groups, and tells an application about all of that over HTTP. It is the engine of [UniConnect](https://github.com/parewes/UniConnect) for
Windows, macOS and Linux and of UniConnect for OpenWrt, and it works on its own: no application is needed.

```mermaid
flowchart LR
  A["Programs"] --> T["Tunnel<br/>SOCKS5 · HTTP"]
  T --> R{"Rules<br/>site · address · program"}
  D["DNS profiles"] --- R
  R -->|VPN| G["Servers and groups"]
  R -->|direct| N["Network card"]
  R -->|adaptive| Z["Module against blocking"]
  R -->|reject| X["Refused at once"]
```

## 🆕 What's new in 2.1

Up to version 2.0 it was three engines (sing-box, Xray-core, mihomo) in one file. **Since 2.1.0 none of them is inside**: the protocols, transports,
tunnel, routing, DNS and the module against blocking are written here. The three are only the servers that the core is tested with
([interop/](interop), a module of its own that is not part of the program).

<table>
<tr>
<td width="50%" valign="top">

**🧠 An engine of its own**<br>
Three profiles instead of one file: 19 to 25 MiB instead of 106. The ports are open 4–11 ms after the start in Linux, an idle core takes 3 MiB.

</td>
<td width="50%" valign="top">

**🌐 A tunnel in three systems**<br>
Wintun in Windows, TUN in Linux and OpenWrt, utun in macOS, on the TCP/IP stack of gVisor. Routes, DNS and the program behind every connection.

</td>
</tr>
<tr>
<td valign="top">

**⚡ Services without a server**<br>
The module `adaptive` finds a way to open Discord, YouTube and others by itself, keeps it for every network and makes new ways when the ready ones do not help. It steps aside if it is in the way.

</td>
<td valign="top">

**🔄 Another config on the fly**<br>
The tunnel stays, and connections whose way has not changed go on. If the server of a rule does not work, the connection fails: it does not go past the VPN in silence, and neither does its DNS question.

</td>
</tr>
<tr>
<td valign="top">

**🏢 Work VPNs**<br>
OpenVPN, OpenConnect (Cisco AnyConnect), IKEv2/IPsec and L2TP/IPsec in Core Full, all without a network adapter of their own.

</td>
<td valign="top">

**🔎 Every decision has a reason**<br>
`explain` says where a connection would go and why; the list of connections and the log say the same. Counters for VPN, direct and local traffic apart.

</td>
</tr>
</table>

Everything, with what is gone: [CHANGELOG.md](CHANGELOG.md).

## 🧩 Three profiles

| | Lite | Lite Adaptive | Full |
|---|:---:|:---:|:---:|
| For | routers, small machines | UniConnect, everyday use | rare and office protocols |
| Size, Windows x64 | 19 MiB | 21 MiB | 25 MiB |
| VLESS (Vision, REALITY, XHTTP, Encryption), VMess, Trojan, Shadowsocks, Hysteria 2, TUIC, WireGuard, AmneziaWG, AnyTLS, NaiveProxy, TrustTunnel, SSH, SOCKS5, HTTP | ✅ | ✅ | ✅ |
| Tunnel, routing by site, address and program, DNS profiles, groups, measuring, API | ✅ | ✅ | ✅ |
| Services that open without a server (`adaptive`), DNS tunnel dnstt | — | ✅ | ✅ |
| OpenVPN, OpenConnect, IKEv2/IPsec, L2TP/IPsec, Hysteria 1, Snell, ShadowsocksR, Mieru, Sudoku, gost relay, restls | — | — | ✅ |

What a profile does not have is not in its file at all. A server that needs another profile is an error that says so. The whole registry with what
each entry was tested with: [docs/PROTOCOLS.md](docs/PROTOCOLS.md) or `uniconnect-core protocols --all`. PPTP is left out on purpose: its
cryptography is broken.

## 📥 Download

The files are on the [releases page](https://github.com/parewes/uniconnect-core/releases/latest), `SHA256SUMS` next to them. The names are
`uniconnect-core-<profile>-2.1.0-<system>`:

| System | Lite | Lite Adaptive | Full |
|---|---|---|---|
| **Windows** x64 | [lite](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-lite-2.1.0-windows-x64.exe) | [adaptive](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-adaptive-2.1.0-windows-x64.exe) | [full](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-full-2.1.0-windows-x64.exe) |
| **Windows** ARM64 | [lite](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-lite-2.1.0-windows-arm64.exe) | [adaptive](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-adaptive-2.1.0-windows-arm64.exe) | [full](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-full-2.1.0-windows-arm64.exe) |
| **Linux** x64 | [lite](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-lite-2.1.0-linux-x64) | [adaptive](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-adaptive-2.1.0-linux-x64) | [full](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-full-2.1.0-linux-x64) |
| **Linux** ARM64 | [lite](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-lite-2.1.0-linux-arm64) | [adaptive](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-adaptive-2.1.0-linux-arm64) | [full](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-full-2.1.0-linux-arm64) |
| **Linux** ARMv7 | [lite](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-lite-2.1.0-linux-armv7) | [adaptive](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-adaptive-2.1.0-linux-armv7) | [full](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-full-2.1.0-linux-armv7) |
| **OpenWrt** mipsle, softfloat | [lite](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-lite-2.1.0-linux-mipsle) | [adaptive](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-adaptive-2.1.0-linux-mipsle) | [full](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-full-2.1.0-linux-mipsle) |
| **OpenWrt** mips, softfloat | [lite](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-lite-2.1.0-linux-mips) | [adaptive](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-adaptive-2.1.0-linux-mips) | [full](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-full-2.1.0-linux-mips) |
| **macOS** Apple Silicon | [lite](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-lite-2.1.0-darwin-arm64) | [adaptive](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-adaptive-2.1.0-darwin-arm64) | [full](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-full-2.1.0-darwin-arm64) |
| **macOS** Intel | [lite](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-lite-2.1.0-darwin-x64) | [adaptive](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-adaptive-2.1.0-darwin-x64) | [full](https://github.com/parewes/uniconnect-core/releases/download/v2.1.0/uniconnect-core-full-2.1.0-darwin-x64) |

In Linux, macOS and OpenWrt run `chmod +x` first. Every file is started before a release: on a machine of its own system, those for ARMv7 and MIPS
in an emulator. A ready application with a window is [UniConnect](https://github.com/parewes/UniConnect).

## 🚀 Quick start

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

```bash
uniconnect-core check -c config.json      # is it right? nothing is started
uniconnect-core run -c config.json        # SOCKS5 and HTTP at 127.0.0.1:10808
```

A tunnel needs an administrator in Windows and root in Linux and macOS. Proxies need neither. Two kinds of configs are understood:

* **version 3**, the own one: it says what is wanted ("Claude goes through this server and has this DNS") and leaves the order of the rules to the
  core. [docs/FORMAT3.md](docs/FORMAT3.md)
* **the one of UniConnect Desktop**: the syntax of sing-box for inbounds, DNS, rules and groups, with servers written as in sing-box, Xray or Clash. A
  field that the core does not know is an error or a warning, never silence.

<details>
<summary><b>All commands</b></summary>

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
* `--stop-on-stdin-close` stops the core when its stdin closes: that is how a child process is stopped cleanly in Windows. With it the core also takes
  `reload`, `renew` and `adaptive` from stdin; elsewhere SIGHUP reads the config again. The tunnel stays.

</details>

## 📚 Library

```bash
go get github.com/parewes/uniconnect-core/v2@v2.1.0
```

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

## 📊 Next to the core before

| Linux x64, machines of GitHub | 2.1 Lite Adaptive | the core before (three engines) |
|---|---:|---:|
| Size of the file, Windows x64 | 21 MiB | 106 MiB |
| Start until the ports are open | 11 ms | 23 ms |
| Memory when idle | 3.1 MiB | 9.1 MiB |
| Memory with 500 open VLESS connections | 58 MiB | 92 MiB |
| VLESS, Vision, REALITY | 8385 Mbit/s | 8361 Mbit/s |
| Shadowsocks 2022 | 8188 Mbit/s | 6714 Mbit/s |
| Hysteria 2 | 3782 Mbit/s | 3967 Mbit/s |

The client, the server and the site were on one machine: the numbers compare the cores, they do not foretell the speed at home. All of them and what was
not measured: [docs/MEASUREMENTS.md](docs/MEASUREMENTS.md).

## 🛠 Build

Go 1.27 is all that is needed; there is no cgo.

```bash
scripts/build.sh dist windows/amd64 linux/arm64   # three profiles of each, and SHA256SUMS
go build -tags lite ./cmd/uniconnect-core         # or one: lite, full, no tag is Lite Adaptive
go test ./native ./uni/... ./unblock ./subscription ./cmd/...
```

The same commit gives the same bytes: the script fixes the version of Go, and GitHub Actions builds the programs for Windows x64 and Linux ARM64 twice
and compares. `scripts/audit.sh` stops the build if an engine of somebody else is in a program.

## 📖 Documents

| | |
|---|---|
| [PROTOCOLS](docs/PROTOCOLS.md) | every protocol, its profile and what it was tested with |
| [FORMAT3](docs/FORMAT3.md) | the config of version 3 |
| [API](docs/API.md) · [SDK](docs/SDK.md) | HTTP and stdin · the Go library |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | how it is made |
| [STATUS](docs/STATUS.md) | what is tested and what is not |
| [MEASUREMENTS](docs/MEASUREMENTS.md) | size, memory and speed |
| [DEPENDENCIES](docs/DEPENDENCIES.md) | the code of others and why it is there |

## ⚖️ License

[GPL-3.0](LICENSE). Whose work the engine is built on: [NOTICE](NOTICE). UniConnect Core is not connected with the authors of sing-box, Xray-core, mihomo
or of any protocol it speaks.

---

<a id="русский"></a>

## Русский

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/core-ru-dark.jpg">
  <img src="docs/images/core-ru-light.jpg" alt="UniConnect Core: Lite, Lite Adaptive и Full" width="100%">
</picture>

**UniConnect Core** — собственное ядро VPN и прокси на Go: одна программа, один туннель, один конфиг. Оно работает в
[UniConnect](https://github.com/parewes/UniConnect) для Windows, macOS и Linux и в UniConnect для OpenWrt, а может и само по себе.

До версии 2.0 внутри были три чужих движка: sing-box, Xray-core и mihomo. **С версии 2.1.0 их там нет.** Они остались только в тестах — как серверы, с
которыми ядро проверяется.

### Три ядра

| | Для чего | Windows x64 |
|---|---|---:|
| **Core Lite** | Роутеры и слабые машины: популярные протоколы, туннель, маршруты, DNS, группы | 19 МБ |
| **Core Lite Adaptive** | UniConnect на компьютере: то же и модуль, с которым сервисы открываются без сервера | 21 МБ |
| **Core Full** | Ещё OpenVPN, OpenConnect, IKEv2, L2TP/IPsec и редкие протоколы | 25 МБ |

Файлы — на [странице выпусков](https://github.com/parewes/uniconnect-core/releases/latest) и в [таблице выше](#-download): Windows, Linux, OpenWrt и
macOS.

### Что нового в 2.1

- **Своё ядро**: файл 19–25 МБ вместо 106, запуск в 2–5 раз быстрее, памяти в простое 3 МБ вместо 9.
- **Туннель в трёх системах**: Windows, Linux и OpenWrt, macOS — с маршрутами, DNS и программой для каждого соединения.
- **Сервисы без сервера**: модуль сам подбирает способ для каждой сети, а если мешает — отходит в сторону.
- **Новый конфиг на ходу**: туннель не останавливается, соединения с прежним маршрутом живут дальше.
- **Ничего мимо VPN молча**: сервер правила не работает — соединение и его DNS-запрос не уходят напрямую.
- **Рабочие VPN**: OpenVPN, OpenConnect (Cisco AnyConnect), IKEv2 и L2TP/IPsec без отдельного сетевого адаптера.
- **Причина у каждого решения**: `explain`, список соединений и журнал говорят, какое правило сработало.

Документы: [протоколы](docs/PROTOCOLS.md) · [конфиг](docs/FORMAT3.md) · [API](docs/API.md) · [Go SDK](docs/SDK.md) ·
[устройство](docs/ARCHITECTURE.md) · [что проверено](docs/STATUS.md) · [замеры](docs/MEASUREMENTS.md) · [чужой код](docs/DEPENDENCIES.md) ·
[изменения](CHANGELOG.md).

Новости проекта — в Telegram: [@uniconnect_app](https://t.me/uniconnect_app).
