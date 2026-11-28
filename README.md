# UniConnect Core

One core for UniConnect: **sing-box + Xray-core + mihomo (Clash.Meta)** in a single process.
Standalone project: works on its own (servers, routers, scripts, your own clients) and is also the core of the [UniConnect](https://github.com/parewes/UniConnect) app.

**Download:** [latest release](https://github.com/parewes/uniconnect-core/releases/latest).

[Русский ниже](#русский)

## What's inside

* **sing-box** — TUN, routing rules, DNS, Hysteria2, TUIC, ShadowTLS, WireGuard, web panel (`clash_api`).
* Outbound **`"type": "xray"`** — Xray-core inside: XHTTP, REALITY, Vision, mKCP, XDRIVE, VLESS Encryption and balancers
  from JSON subscriptions (fields `outbounds`, `balancer`, `observatory` / `burstObservatory`, `log_level`;
  the old `vnext` / `servers` format is converted automatically).
* Outbound **`"type": "clash"`** — a mihomo proxy taken as is from a Clash subscription (`"proxy": { name, type, server, … }`):
  AmneziaWG (`wireguard` + `amnezia-wg-option`), Hysteria v1, TUIC v4, AnyTLS, SSR, Snell, Mieru, Sudoku, SSH, MASQUE,
  TrustTunnel, OpenVPN and others.

Xray and mihomo sockets are bound to the real network adapter (like `auto_detect_interface` in sing-box), so there are no loops in TUN mode.
For IP-level protocols (WireGuard/AmneziaWG, OpenVPN, MASQUE) domains are resolved by the sing-box DNS.

## Usage

```
uniconnect-core run -c config.json [-D working_dir] [--stop-on-stdin-close]
uniconnect-core check -c config.json [-D working_dir]
uniconnect-core version
```

The config is a normal **sing-box config** plus the two outbound types above. Example:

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

`--stop-on-stdin-close` stops the core cleanly when its stdin is closed (on Windows the TUN adapter is removed in time).

## Files in a release

| System | File |
|---|---|
| Windows x64 | `uniconnect-core-windows-amd64.exe` |
| Linux x64 / ARM64 | `uniconnect-core-linux-amd64`, `uniconnect-core-linux-arm64` |
| Linux ARMv7 (Raspberry Pi, many routers) | `uniconnect-core-linux-armv7` |
| macOS Apple Silicon / Intel | `uniconnect-core-macos-arm64`, `uniconnect-core-macos-intel` |
| OpenWrt MIPS (softfloat) | `uniconnect-core-openwrt-mipsle`, `uniconnect-core-openwrt-mips` |

On Linux, macOS and OpenWrt run `chmod +x` first. The binary is large (~100 MB, three cores inside): routers need free space
on USB storage or extroot. On OpenWrt choose `mipsle` for most MediaTek/Atheros/Qualcomm MIPS routers, `mips` for big-endian ones
(check with `opkg print-architecture`), `armv7`/`arm64` for ARM routers.

## Build

Go 1.27+:

```bash
git clone https://github.com/parewes/uniconnect-core && cd uniconnect-core
go build -trimpath -tags "$(cat BUILD_TAGS)" -ldflags "$(cat BUILD_LDFLAGS)" -o uniconnect-core .
```

Targets: `GOOS=windows GOARCH=amd64`, `linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`,
`linux/arm` with `GOARM=7`, `linux/mipsle` and `linux/mips` with `GOMIPS=softfloat`. Always `CGO_ENABLED=0`.
GitHub Actions builds all of them for every tag like `v1.0.0`.

## License

UniConnect Core links [sing-box](https://github.com/SagerNet/sing-box), [Xray-core](https://github.com/XTLS/Xray-core) and
[mihomo](https://github.com/MetaCubeX/mihomo); they are licensed under GPL-3.0, so the core binary is distributed under GPL-3.0 as well.

---

## Русский

**UniConnect Core** — одно ядро: **sing-box + Xray + mihomo (Clash)** в одном процессе. Отдельный проект: работает само по себе
(серверы, роутеры, скрипты, свои клиенты) и служит ядром программы [UniConnect](https://github.com/parewes/UniConnect).
Скачать: [последний релиз](https://github.com/parewes/uniconnect-core/releases/latest) — файлы для Windows, Linux (x64, ARM64, ARMv7), macOS и OpenWrt (mips, mipsle).

* sing-box держит TUN, правила, DNS и свои протоколы (Hysteria2, TUIC, ShadowTLS, WireGuard…);
* исходящий `"type": "xray"` — Xray внутри: XHTTP, REALITY, mKCP, XDRIVE, VLESS Encryption, балансировщики из JSON-подписок;
* исходящий `"type": "clash"` — прокси mihomo из Clash-подписки как есть: AmneziaWG, Hysteria v1, TUIC v4, AnyTLS, SSR, Snell, Mieru, SSH, OpenVPN и др.

Запуск: `uniconnect-core run -c config.json` (формат конфига — sing-box плюс два типа выше, пример выше).
На Linux, macOS и OpenWrt сначала `chmod +x`. Ядро большое (~100 МБ): на роутере нужна флешка или extroot.
Для большинства MIPS-роутеров OpenWrt (MediaTek, Atheros, Qualcomm) — файл `openwrt-mipsle`, для big-endian — `openwrt-mips`
(проверить: `opkg print-architecture`), для ARM-роутеров — `linux-armv7` или `linux-arm64`.

Сборка (Go 1.27+): `go build -trimpath -tags "$(cat BUILD_TAGS)" -ldflags "$(cat BUILD_LDFLAGS)" -o uniconnect-core .`
