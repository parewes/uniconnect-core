# Реестр протоколов

Сделано из `native/protocols.go`; тот же список печатает `uniconnect-core protocols --all`. Тест следит, чтобы они не разошлись.

`tested` — проверено с чужой программой из столбца «С чем»; `written` — написано и проверено только своими тестами; `no` — нет.

## Протоколы

| Имя | Что это | Lite | Lite Adaptive | Full | UDP | Состояние | С чем | Замечание |
|---|---|---|---|---|---|---|---|---|
| `vless` | VLESS: Vision, REALITY, TLS, XUDP, Encryption (X25519, ML-KEM-768) | да | да | да | yes | tested | Xray, sing-box | ML-DSA-65 in REALITY is written but not tested; no reverse connections |
| `vmess` | VMess with the AEAD header | да | да | да | yes | tested | Xray, sing-box | alterId above 0 was given up by servers |
| `trojan` | Trojan | да | да | да | yes | tested | Xray, sing-box |  |
| `shadowsocks` | Shadowsocks AEAD and 2022, keys of users, UDP over TCP | да | да | да | yes | tested | Xray, sing-box |  |
| `hysteria2` | Hysteria 2: Salamander, Gecko, port hopping | да | да | да | yes | tested | sing-box | no Realm |
| `tuic` | TUIC v5 | да | да | да | yes | tested | sing-box | no v4 |
| `wireguard` | WireGuard, reserved bytes for WARP | да | да | да | yes | tested | wireguard-go |  |
| `amneziawg` | AmneziaWG 1.x, 2.0, 3 | да | да | да | yes | tested | amneziawg-go | in a config: wireguard with "amnezia"; not tried with a server of Amnezia |
| `anytls` | AnyTLS | да | да | да | over-tcp | tested | sing-box |  |
| `naive` | NaiveProxy over HTTP/2 and HTTP/3 | да | да | да | over-tcp | tested | Caddy of its author | HTTP/2 is of Go, not of Chrome |
| `trusttunnel` | TrustTunnel over HTTP/2 and HTTP/3 | да | да | да | yes | tested | TrustTunnel |  |
| `ssh` | SSH | да | да | да | no | tested | golang.org/x/crypto/ssh | SSH has no UDP |
| `socks` | SOCKS5 | да | да | да | yes | tested | sing-box | no SOCKS4 |
| `http` | HTTP and HTTPS CONNECT | да | да | да | no | tested | sing-box |  |
| `hysteria` | Hysteria 1 | — | — | да | yes | tested | Hysteria 1.3.5 | no faketcp |
| `snell` | Snell 1–6 | — | — | да | yes | tested | sing-box, mihomo |  |
| `ssr` | ShadowsocksR | — | — | да | no | tested | ShadowsocksR | old and weak; no auth_chain_c–f |
| `mieru` | Mieru | — | — | да | yes | tested | mihomo |  |
| `sudoku` | Sudoku | — | — | да | no | tested | Sudoku, mihomo | not inside of an HTTP tunnel |
| `gost-relay` | gost relay | — | — | да | yes | tested | gost 3 |  |
| `openvpn` | OpenVPN over UDP and TCP | — | — | да | yes | tested | OpenVPN | tls-auth, tls-crypt, tls-crypt-v2; compression is refused, there is no tap |
| `openconnect` | OpenConnect, Cisco AnyConnect | — | — | да | yes | tested | ocserv | in TLS, without DTLS; no login in a browser |
| `ikev2` | IKEv2/IPsec | — | — | да | yes | tested | strongSwan | a shared key, EAP-MSCHAPv2 or a certificate; always in UDP; no 3DES, no groups of 1024 bits |
| `l2tp` | L2TP/IPsec | — | — | да | yes | tested | strongSwan and xl2tpd | IKEv1 with a shared key, only IPv4; no 3DES, no groups of 1024 bits |
| `dnstt` | DNS tunnel (dnstt) over DoH, DoT or UDP | — | да | да | no | tested | dnstt-server | only a way to a server, and a slow one; off unless a config asks for it |
| `masque` | MASQUE | — | — | — |  | no |  | not written |
| `shadowquic` | ShadowQUIC | — | — | — |  | no |  | not written |
| `pptp` | PPTP | — | — | — |  | no |  | historical: MS-CHAPv2 and MPPE are broken, it is left out on purpose |

## Транспорты и маскировка

| Имя | Что это | Lite | Lite Adaptive | Full | UDP | Состояние | С чем | Замечание |
|---|---|---|---|---|---|---|---|---|
| `tcp` | TCP, with TLS, REALITY or without | да | да | да |  | tested | Xray, sing-box |  |
| `http-header` | TCP with an HTTP header | да | да | да |  | tested | Xray |  |
| `ws` | WebSocket, early data | да | да | да |  | tested | Xray, sing-box |  |
| `httpupgrade` | HTTPUpgrade | да | да | да |  | tested | Xray, sing-box |  |
| `grpc` | gRPC | да | да | да |  | tested | Xray, sing-box |  |
| `http` | HTTP/2 | да | да | да |  | tested | Xray, sing-box |  |
| `xhttp` | XHTTP: packet-up, stream-up, stream-one, XMUX, HTTP/3 | да | да | да |  | tested | Xray |  |
| `mkcp` | mKCP with all headers | да | да | да |  | tested | Xray |  |
| `shadowtls` | ShadowTLS 1–3 | да | да | да |  | tested | sing-box, mihomo |  |
| `obfs-http` | simple-obfs: http, tls | да | да | да |  | tested | mihomo |  |
| `v2ray-plugin` | v2ray-plugin, gost-plugin | да | да | да |  | tested | v2ray-plugin, gost | not over QUIC |
| `restls` | restls | — | — | да |  | tested | mihomo |  |
| `ech` | Encrypted Client Hello | да | да | да |  | tested | Xray, sing-box |  |
| `unblock` | The first packets to a server in pieces | да | да | да |  | tested | a filter in the tests |  |
| `kcptun` | kcptun | — | — | — |  | no |  | not written |

## Мультиплексоры

| Имя | Что это | Lite | Lite Adaptive | Full | UDP | Состояние | С чем | Замечание |
|---|---|---|---|---|---|---|---|---|
| `h2mux` | h2mux, smux, yamux | да | да | да |  | tested | sing-box | no TCP Brutal: it needs a module of the kernel |
| `cool` | mux.cool | да | да | да |  | tested | Xray | for VLESS |

## Группы серверов

| Имя | Что это | Lite | Lite Adaptive | Full | UDP | Состояние | С чем | Замечание |
|---|---|---|---|---|---|---|---|---|
| `selector` | One server that the owner chooses | да | да | да |  | tested |  |  |
| `urltest` | The fastest server | да | да | да |  | tested |  |  |
| `balance` | All servers together, a dead one drops out | да | да | да |  | tested |  |  |
| `round-robin` | All servers, one after another | да | да | да |  | tested |  |  |
| `least-load` | The balancers of Xray | да | да | да |  | tested |  | without costs |

## Возможности

| Имя | Что это | Lite | Lite Adaptive | Full | UDP | Состояние | С чем | Замечание |
|---|---|---|---|---|---|---|---|---|
| `reload` | Another config without stopping the tunnel | да | да | да |  | tested |  | a change of the tunnel itself needs a new start |
| `remote-dns` | Servers find the names of sites themselves | да | да | да |  | written |  | TCP; packets go to an address that our DNS has found through the server |
| `measure` | Delays, each with what it is | да | да | да |  | written |  |  |
| `adaptive` | Services that open without a server | — | да | да |  | tested | a filter in the tests | not tried where sites are really blocked |
