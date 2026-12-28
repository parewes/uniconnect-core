# Changelog

## Unreleased

* `unblock` outbound, `balance` group and the `probe` command (used by UniConnect 2.0).
* An engine of our own (package `uni`): VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP, Hysteria 2, TUIC, WireGuard, AmneziaWG, AnyTLS,
  SSH, Snell, ShadowsocksR, ShadowTLS, Mieru, Sudoku, NaiveProxy, TrustTunnel, Hysteria 1, the relay of gost and the plugins obfs,
  v2ray-plugin, gost-plugin, shadow-tls and restls of Shadowsocks. Also VLESS Encryption, mKCP, XHTTP over HTTP/3 and ECH,
  multiplexing (h2mux, smux, yamux, mux.cool), the HTTP header of TCP, balancers and chains of Xray.
  Servers run on it if everything they use has been tested; `engines` shows which do, `--old-engines` switches it off.
* Configs of version 3: services, rules, DNS profiles; commands `services` and `explain`.
* `adaptive` in configs of version 3: chosen services get through blocking by name without a server; command `adapt`.

## v2.0.0 — 2026-12-02

UniConnect Core is now a Go library with a command line tool on top.

**Library**
- Package `unicore`: `New → Start → Close`, `Check`, `Protocols`, `Version`, `MemoryOptions`, `ReleaseMemory`.
- Module path `github.com/parewes/uniconnect-core/v2`.

**Protocols**
- OpenVPN and OpenConnect (Cisco AnyConnect, ocserv).
- NaiveProxy in the Windows build: the Chromium network library is embedded and unpacked only on first use.
- `dnstt`: a tunnel through DNS (DoH, DoT, plain DNS) for networks where only DNS gets through.
- Xray: `"allowInsecure": true` from older subscriptions works again — the server certificate is pinned once before the start (new Xray refuses the key).

**Memory**
- GC target 50 %, soft memory limit (a quarter of the RAM, 32–256 MiB) and an idle reclaimer.
- 30 s after heavy traffic: 12.7 MiB instead of 36.2 MiB; peak 28 MiB instead of 36 MiB. Idle stays ~8 MiB.
- Xray links only its client parts (no CLI commands, API, metrics or TOML/YAML loaders).
- New flags: `--memory-limit`, `--gc-percent`, `--no-reclaim`; new command `protocols`.

**Tests**
- `unicore/e2e_test.go`: 43 end-to-end cases, every protocol of every engine against a real server, TCP and UDP. CI runs them before building a release.

## v1.0.0 — 2026-11-29

First release: sing-box, Xray-core and mihomo in one binary for Windows, Linux, macOS and OpenWrt.
