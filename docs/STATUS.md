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

Собирается для: Windows x64/ARM64, Linux x64/ARM64/ARMv7, macOS ARM64/Intel, OpenWrt mipsle/mips.
Xiaomi AX3000T — это Linux ARM64.

## Дальше

| Этап | Состояние |
|---|---|
| 2. Hysteria 2/1, TUIC, WireGuard / AmneziaWG, ShadowTLS, AnyTLS, импорт конфигов Xray и Clash | нет |
| 3. NaiveProxy, Sudoku v1/v2, Snell, SSH, SSR, Mieru, MASQUE, TrustTunnel, ShadowQUIC, gost, плагины | нет |
| 4. Маршрутизация, DNS, TUN | нет, есть проект |
| 5. Adaptive, Telegram | нет, есть проект |
| 6. OpenVPN, OpenConnect, Tor, группы, перезагрузка на новых частях, удаление старых движков | нет |

## Проверки

Написаны, но **не запускались** (на рабочем компьютере пользователя тесты запрещены):

* `unicore/native_test.go` — 25 вариантов клиентов против серверов sing-box и Xray внутри 127.0.0.1: загрузка по TCP с уже
  отменённым контекстом дозвона, UDP пакетами разного размера, цепочка из двух серверов, отказ при неверном ключе REALITY;
* `uni/.../*_test.go` — разбор блоков Vision при любой нарезке, границы TLS-записей, параметры XHTTP, окно повторов Shadowsocks.

Запуск в тестовом окружении:

```
go test -tags "$(cat BUILD_TAGS)" -ldflags=-checklinkname=0 -count=1 ./uni/... 
go test -tags "$(cat BUILD_TAGS)" -ldflags=-checklinkname=0 -count=1 -run TestNativeEngine -v ./unicore
```
