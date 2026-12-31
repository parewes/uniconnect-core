# Changelog

## v2.1.0 — 2026-12-31

The core is an engine of its own. sing-box, Xray-core and mihomo are gone from the program: no code, no files, no way back to them.

**Three profiles** instead of one file: Core Lite, Core Lite Adaptive, Core Full. A program for Windows x64 takes 19 to 25 MiB
instead of 109.

**The adaptive module does not get in the way** (after a failure on a real computer, 2026-12-29: with the module on, nothing that was opened
directly on ports 80 and 443 got through)
- It looks whether ordinary sites open with it. When they open only without it, it switches itself off and says so.
- It is given up when the packets it has caught cannot be put back, instead of losing them in silence.
- Services without links to check (games) are left alone until their connections begin to fail.

**A connection that does not say its site** (games, calls) is known by the address our DNS has given out for it, if the config asks for
`reverse_mapping`. An address that several sites share counts only when a rule fits all of them.

**New**
- A tunnel of our own (Wintun in Windows, TUN in Linux and OpenWrt, utun in macOS) on the TCP/IP stack of gVisor, with routes, DNS and, in
  Windows, the protection against leaks. If the core is killed, the network is as it was before.
- Rules of UniConnect Desktop (the syntax of sing-box) and configs of version 3, decided by one engine. Every decision has a reason:
  `explain`, the list of connections, the log.
- Rules by program also for connections through a proxy, in Windows, Linux and macOS, and by the machine that has sent the packet (`source`).
- `adaptive`: services open without a server. The core finds a way by itself, keeps it for every network and makes new ways if the
  ready ones do not help. Windows (WinDivert) and Linux (NFQUEUE).
- OpenVPN, OpenConnect, IKEv2/IPsec and L2TP/IPsec in Core Full, all without a network adapter of their own.
- HTTP API with counters for VPN, direct and local traffic apart, `measure`, `explain`, `adaptive`.
- Another config without stopping the tunnel; connections whose way has not changed go on.
- A new connection from a port that has just been in use opens at once: programs that open thousands of them do not wait.
- `import` of links, subscriptions (Clash, Xray, sing-box, base64) and `.ovpn` files.
- Builds that can be repeated byte by byte, and a check that no engine of others is inside.

**Gone**
- Package `unicore` and the flag `--old-engines`. The library is `native` now, see docs/SDK.md. The old code lives in `interop/`, only
  for tests.
- Protocols that only the old engines had: MASQUE, ShadowQUIC, kcptun, Tor, Tailscale, ZeroTier, EasyTier, XDRIVE. A server that needs
  them is an error with this reason.
- NaiveProxy with the network library of Chrome in the Windows build: our own client works everywhere now.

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
