# Состояние собственного движка

Обновлено 27.12.2026. Ветка `own-engine`.

**Главное:** новый движок (`uni/`) написан частично и пока **ни к чему не подключён**. Программа `uniconnect-core` по-прежнему
работает на sing-box, Xray-core и mihomo. Ни один протокол нового движка ещё не проверялся на живом соединении.

Состояния: *написан* — код есть и собирается на всех платформах; *проверен* — прошёл `TestNativeEngine` с настоящим сервером.

## Этап 1

| Часть | Состояние | Чего пока нет |
|---|---|---|
| Общие интерфейсы, прямой выход | написан | |
| TLS: Go, отпечатки браузеров, закрепление сертификата | написан | ECH |
| REALITY (в том числе ML-DSA-65) | написан | обход страниц «пауком» сокращён до одного запроса |
| WebSocket (с ранними данными), HTTPUpgrade | написан | |
| gRPC, HTTP/2 | написан | |
| XHTTP: packet-up, stream-up, stream-one, XMUX, отдельная загрузка | написан | HTTP/3; настройки HTTP/2 не повторяют Chrome один в один |
| VLESS: Vision, XUDP, обычный UDP | написан | VLESS Encryption (ML-KEM) — конфиг с ней отклоняется с ошибкой |
| VMess (AEAD), XUDP | написан | |
| Trojan | написан | |
| Shadowsocks AEAD и 2022, ключи пользователей | написан | плагины, UDP поверх TCP |
| SOCKS5, HTTP CONNECT | написан | SOCKS4 |
| TCP с HTTP-заголовком, mKCP, XDRIVE, маскировки `finalmask` | нет | |

## Этап 2

| Часть | Состояние | Чего пока нет |
|---|---|---|
| Один QUIC на весь движок: BBR, Brutal, рукопожатие как у Chrome, 0-RTT | написан | cubic и new_reno в TUIC — встроенный алгоритм библиотеки |
| Hysteria 2: Salamander, Gecko, смена портов, UDP | написан | Realm (соединение через NAT), мультиплексирование |
| TUIC v5: UDP датаграммами и потоками, 0-RTT | написан | TUIC v4 |
| WireGuard, reserved для WARP, несколько серверов | написан | один UDP-сокет — одна версия IP |
| AmneziaWG 1.x, 2.0 и 3 | написан | |
| AnyTLS: схемы заполнения, повторное использование, UDP поверх TCP | написан | |
| Единый формат серверов (`uni/config`), цепочки через `via` | написан | `unblock` пока отклоняется с ошибкой |
| Импорт (`uni/importer`) | написан | см. ниже |
| Hysteria 1, ShadowTLS | нет, отложены | |

Импорт понимает:

* **конфиг ядра** в нынешнем виде (формат sing-box с типами `xray`, `clash`, `unblock`, `balance`) — серверы и группы; правила, DNS и
  входы относятся к этапу 4;
* **Xray**: `outbounds`, балансировщик, `observatory`; старые `vnext` / `servers`, `proxySettings`, `dialerProxy`, `allowInsecure`,
  `pinnedPeerCertSha256`, `extra` и `downloadSettings` у XHTTP;
* **Clash / mihomo**: записи `proxies`, уже разобранные из YAML или в JSON (самого разбора YAML в движке нет);
* **ссылки**: vless, vmess, trojan, ss, socks, hysteria2, tuic, anytls, wireguard.

Сервер, который движок ещё не умеет, пропускается с предупреждением. Поле, которое никто не прочитал, тоже попадает в
предупреждения, а не пропадает молча. Пароли и сами ссылки в предупреждения не пишутся.

Собирается для: Windows x64/ARM64, Linux x64/ARM64/ARMv7, macOS ARM64/Intel, OpenWrt mipsle/mips.
Xiaomi AX3000T — это Linux ARM64.

## Дальше

| Этап | Состояние |
|---|---|
| 2, остаток: Hysteria 1, ShadowTLS | нет |
| 3. NaiveProxy, Sudoku v1/v2, Snell, SSH, SSR, Mieru, MASQUE, TrustTunnel, ShadowQUIC, gost, плагины | нет |
| 4. Маршрутизация, DNS, TUN | нет, есть проект |
| 5. Adaptive, Telegram | нет, есть проект |
| 6. OpenVPN, OpenConnect, Tor, группы, перезагрузка на новых частях, удаление старых движков | нет |

## Чужой код в движке

Целых движков нет. Библиотеки: `apernet/quic-go` (QUIC), `refraction-networking/utls` (отпечатки TLS), `amneziawg-go` и
`wireguard-go` (WireGuard), `gvisor` (сетевой стек туннеля), `lukechampine.com/blake3`, `golang.org/x`. Алгоритм BBR
(`uni/quicx/bbr`, `uni/quicx/pacer`) перенесён почти без изменений из Hysteria и Xray-core. Подробнее — в `NOTICE`.

## Проверки

Написаны, но **не запускались** (на рабочем компьютере пользователя тесты запрещены):

* `unicore/native_test.go` — 39 проверок клиентов против серверов sing-box и Xray внутри 127.0.0.1: загрузка по TCP с уже
  отменённым контекстом дозвона, UDP пакетами разного размера, две цепочки серверов, отказ при неверном ключе REALITY и неверном
  пароле Hysteria 2;
* `uni/proto/wg/wg_test.go` — WireGuard и три версии AmneziaWG против сервера из той же библиотеки (в Windows пропускается);
* `uni/importer/importer_test.go` — конфиг в том виде, в каком его пишет UniConnect 2.1, а также Xray, Clash и ссылки;
* остальные `uni/.../*_test.go` — блоки Vision, границы TLS-записей, параметры XHTTP, окно повторов Shadowsocks.

Запуск в тестовом окружении:

```
go test -tags "$(cat BUILD_TAGS)" -ldflags=-checklinkname=0 -count=1 ./uni/... 
go test -tags "$(cat BUILD_TAGS)" -ldflags=-checklinkname=0 -count=1 -run TestNativeEngine -v ./unicore
```
