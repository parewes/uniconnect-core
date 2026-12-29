# Чужой код в ядре

Движков sing-box, Xray-core и mihomo в программах нет: ни кода, ни готовых файлов, ни запасного пути. Это проверяет `scripts/audit.sh` на
каждой сборке: он смотрит `go.mod`, `go.sum` и список пакетов всех двенадцати файлов (три профиля, две системы, два процессора) и
останавливает сборку, если найдёт хоть один. Те же программы нужны тестам как серверы, поэтому лежат отдельным модулем в `interop/`,
который в ядро не попадает.

Свои реализации — это протоколы, транспорты, туннель, маршрутизация, DNS, группы и адаптивный модуль. Готовыми берутся криптография,
TCP/IP, QUIC и то, что нет смысла писать заново.

| Библиотека | Зачем | Лицензия | Lite | Lite Adaptive | Full |
|---|---|---|---|---|---|
| `filippo.io/edwards25519` v1.2.0 | арифметика кривой для Sudoku и restls | BSD-3-Clause | — | — | да |
| `github.com/andybalholm/brotli` v1.2.3 | сжатие сертификатов в TLS restls | MIT | — | — | да |
| `github.com/apernet/quic-go` v0.65.1-0.20261109005002-2895f039137a | QUIC и HTTP/3 с выбором управления скоростью (Hysteria, TUIC, XHTTP/3) | MIT | да | да | да |
| `github.com/emmansun/gmsm` v0.45.3 | нужна kcp-go | MIT | — | да | да |
| `github.com/enfein/mieru/v3` v3.39.0 | протокол Mieru | GPL-3.0 | — | — | да |
| `github.com/florianl/go-nfqueue/v2` v2.1.0 | адаптивный модуль в Linux: очередь пакетов | MIT | — | Linux | Linux |
| `github.com/flynn/noise` v1.0.0 | рукопожатие DNS-туннеля dnstt | BSD-3-Clause | — | да | да |
| `github.com/gaukas/godicttls` v0.0.4 | нужна TLS restls | BSD-3-Clause | — | — | да |
| `github.com/ghodss/yaml` v1.0.1-0.20220118164431-d8423dcdf344 | подписки в формате Clash | MIT, BSD-3-Clause | да | да | да |
| `github.com/google/btree` v1.1.3 | нужна gVisor | Apache-2.0 | да | да | да |
| `github.com/gorilla/websocket` v1.5.3 | WebSocket: транспорт и API | BSD-2-Clause | да | да | да |
| `github.com/hashicorp/yamux` v0.1.2 | мультиплексирование yamux | MPL-2.0 | да | да | да |
| `github.com/juju/ratelimit` v1.0.2 | нужна kcp-go | LGPL-3.0 с исключением для сборки в одну программу | — | да | да |
| `github.com/klauspost/compress` v1.20.4 | сжатие сертификатов в TLS | BSD-3-Clause, Apache-2.0, MIT | да | да | да |
| `github.com/klauspost/cpuid/v2` v2.4.2 | нужна blake3 | MIT | да | да | да |
| `github.com/klauspost/reedsolomon` v1.14.2 | нужна kcp-go | MIT | — | да | да |
| `github.com/mdlayher/netlink` v1.11.2 | адаптивный модуль в Linux | MIT | — | Linux | Linux |
| `github.com/mdlayher/socket` v0.6.0 | нужна netlink | MIT | — | Linux | Linux |
| `github.com/metacubex/amneziawg-go` v0.0.0-20260908071407-0c1c6f40ecd7 | WireGuard и AmneziaWG | MIT | да | да | да |
| `github.com/metacubex/blake3` v0.1.0 | нужна restls | MIT | — | — | да |
| `github.com/metacubex/randv2` v0.2.0 | нужна amneziawg-go | GPL-3.0 | да | да | да |
| `github.com/metacubex/restls-client-go` v0.1.9 | TLS с подписью restls | BSD-3-Clause | — | — | да |
| `github.com/metacubex/wireguard-go` v0.0.0-20250820062549-a6cecdd7f57f | WireGuard: типы и общий код с AmneziaWG | MIT | да | да | да |
| `github.com/miekg/dns` v1.1.73 | сообщения DNS | BSD-3-Clause | да | да | да |
| `github.com/molecule-man/go-brrr` v1.2.0 | сжатие сертификатов brotli в uTLS | MIT | да | да | да |
| `github.com/pion/transport/v5` v5.1.5 | нужна библиотеке WireGuard | MIT | да | да | да |
| `github.com/pkg/errors` v0.9.1 | нужна kcp-go | BSD-2-Clause | — | да | да |
| `github.com/puzpuzpuz/xsync/v4` v4.5.0 | нужна quic-go | Apache-2.0 | да | да | да |
| `github.com/quic-go/qpack` v0.6.0 | заголовки HTTP/3 | MIT | да | да | да |
| `github.com/refraction-networking/utls` v1.8.3-0.20261108164504-a13c59ffe98b | TLS с отпечатком браузера, REALITY | BSD-3-Clause | да | да | да |
| `github.com/sagernet/gvisor` v0.0.0-20260727.0-sing-box-mod.1 | TCP/IP в программе: туннель, WireGuard, OpenVPN, IPsec | Apache-2.0 | да | да | да |
| `github.com/sagernet/nftables` v0.3.0-mod.4.0.20261114074246-0b310c3e010b | адаптивный модуль в Linux: правила очереди | Apache-2.0 | — | Linux | Linux |
| `github.com/xtaci/kcp-go/v5` v5.7.11 | надёжная доставка в DNS-туннеле | MIT | — | да | да |
| `github.com/xtaci/smux` v1.5.62 | мультиплексирование smux | MIT | да | да | да |
| `golang.org/x/crypto` v0.59.0 | ChaCha20, HKDF, SSH, MD4 для MSCHAPv2 | BSD-3-Clause | да | да | да |
| `golang.org/x/exp` v0.0.0-20260410095643-746e56fc9e2f | нужна gVisor и quic-go | BSD-3-Clause | да | да | да |
| `golang.org/x/net` v0.63.0 | HTTP/2, IDNA | BSD-3-Clause | да | да | да |
| `golang.org/x/sync` v0.25.0 | нужна netlink | BSD-3-Clause | — | Linux | Linux |
| `golang.org/x/sys` v0.50.0 | вызовы Windows и Linux | BSD-3-Clause | да | да | да |
| `golang.org/x/text` v0.44.0 | нужна x/net | BSD-3-Clause | да | да | да |
| `golang.org/x/time` v0.15.0 | нужна gVisor | BSD-3-Clause | да | да | да |
| `golang.zx2c4.com/wireguard/windows` v1.1.1 | адреса, маршруты и DNS адаптера в Windows (winipcfg) | MIT | Windows | Windows | Windows |
| `google.golang.org/protobuf` v1.36.12 | сообщения Mieru | BSD-3-Clause | — | — | да |
| `gopkg.in/yaml.v2` v2.4.0 | нужна ghodss/yaml | Apache-2.0, MIT | да | да | да |
| `lukechampine.com/blake3` v1.5.1 | BLAKE3: шифрование VLESS, Shadowsocks 2022 | MIT | да | да | да |
| `www.bamsoftware.com/git/dnstt.git` v1.20260501.0 | DNS-туннель dnstt | CC0 | — | да | да |

«Linux» и «Windows» в таблице — библиотека входит только в сборку для этой системы. Все лицензии совместимы с GPL-3.0, под которой
распространяется ядро. Имена `metacubex` и `sagernet` — это их копии библиотек wireguard-go, amneziawg-go, gVisor и nftables с мелкими
правками, а не части mihomo или sing-box.

## Готовые файлы

| Файл | Откуда | Лицензия | Где |
|---|---|---|---|
| `wintun.dll` 0.14.1 | https://www.wintun.net, подписан WireGuard LLC | [своя](../native/wintun/README.md), разрешает раздавать файл как есть | внутри программы для Windows, сумма проверяется перед загрузкой |
| `WinDivert.dll`, `WinDivert64.sys` 2.2.2-A | https://github.com/basil00/WinDivert | LGPL-3.0 или GPL-2.0 | в ядро не входят; лежат рядом у UniConnect Desktop, ядро сверяет суммы и чужие файлы не загружает |

## Почему это нельзя убрать

- **gVisor.** Туннель, WireGuard, OpenVPN и IPsec отдают целые IP-пакеты, и кто-то должен превратить их в соединения. Свой TCP — это годы
  отладки; gVisor используется в Google и не требует прав администратора.
- **uTLS.** Стандартная библиотека Go не умеет выглядеть как браузер, а REALITY без этого невозможен.
- **quic-go (apernet).** Обычная quic-go не даёт заменить управление скоростью, а Hysteria 2 и TUIC без этого не работают.
- **amneziawg-go.** Проверенная реализация WireGuard; писать свою криптографию задание прямо запрещает.
- **winipcfg.** Те же вызовы Windows, что у официального клиента WireGuard.

## Обновить список

```
scripts/audit.sh          # проверка
scripts/audit.sh report   # и список библиотек каждого профиля
```
