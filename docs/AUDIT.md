# Аудит UniConnect Core

## Было и стало (29.12.2026)

| | 2.0.0 и ветка `own-engine` | 2.1.0, ветка `native-2.1` |
|---|---|---|
| Движки внутри | sing-box, Xray-core, mihomo | один свой |
| Туннель, DNS, правила | sing-box | свои (`native`), стек TCP/IP — gVisor |
| Протоколы | до трёх копий каждого | одна |
| Программ | одна на всех | три профиля |
| Windows x64 | 109 МиБ | 19–25 МиБ |
| Чужих библиотек | больше 200 | 27–45, см. [DEPENDENCIES.md](DEPENDENCIES.md) |
| QUIC / TLS с отпечатком / WireGuard | 4 / 4 / 5 копий | 1 / 1 / 1 |
| Обход блокировок | winws, Cygwin, Lua, 25 файлов BAT | модуль в ядре, драйвер WinDivert |

Что из прежнего использовано: свой движок `uni/`, правила, DNS-профили, модуль `adaptive`, `unblock` и импорт из ветки `own-engine`. Что
написано заново: всё вокруг них — туннель, прокси, узнавание сайтов и программ, конфиг Desktop, группы, перезагрузка, API, память. Старый код,
который держал чужие движки, перенесён в `interop/` и нужен только тестам.

Ошибки 1–3 из списка ниже относятся к чужим движкам и вместе с ними ушли.

## До начала (27.12.2026)

*Ниже — аудит прежнего ядра как он был; «сейчас» в нём — это 27 декабря, ветка `own-engine`.*

Состояние на 27.12.2026, ветка `own-engine` (от `main` плюс горячая перезагрузка). Всё ниже получено чтением исходников и
сборкой. Ядро, VPN, Zapret и сетевые проверки при аудите не запускались; единственный прогон тестов был до запрета, на старых
движках и только внутри 127.0.0.1: 106 прошли, 1 упал (пример `ExampleProtocols` не знал о строке `reload`).

### Из чего ядро состоит сейчас

Три готовых движка (sing-box, Xray-core, mihomo) собраны в один файл. Своего кода около 4 тыс. строк: он передаёт
соединения между ними. TUN, DNS и маршрутизация принадлежат sing-box, остальные два видны ему как обычные выходы.

Цена этого (подсчёт пакетов — на ветке `update/engines-2026-12`, со свежими версиями движков):

| Что | Сколько копий |
|---|---|
| Пакетов Go в сборке | 1887, из них 205 — Tailscale, 70 — gRPC |
| QUIC | 4 (`apernet`, `sagernet`, `metacubex`, `jls`) |
| TLS с подменой отпечатка | 4 (`refraction utls`, `metacubex utls`, `metacubex tls`, `jls-tls`) |
| WireGuard | 5 |
| Сетевой стек gVisor | 2 |
| Мультиплексоры (smux, yamux, sing-mux) | 7 |
| Shadowsocks | 4, VMess — 2, BLAKE3 — 3, WebSocket — 4 |
| Размер Windows x64 без NaiveProxy (`main`) | 109,2 МБ |

### Найденные ошибки

1. **Цепочки в Xray.** `sockopt.dialerProxy` ищет соседний выход в одном на весь процесс списке — том, что создан последним.
   Ядро запускает отдельный Xray на каждый сервер, поэтому при двух и более таких серверах цепочка или фрагментация из
   JSON-подписки может не найти свой узел или взять чужой.
2. **DNS через сервер Xray.** Пул DNS в sing-box отменяет контекст сразу после дозвона, а Xray держит на нём само соединение.
   Соединение с DoT/TCP-сервером через такой выход закрывается, едва открывшись.
3. **Узлы балансировщика без тегов.** Одиннадцатый узел получал тот же тег, что и первый.

Ошибки 1 и 2 найдены по коду, запуском не подтверждены. Черновые исправления лежат в `update/engines-2026-12`; в новом движке
их нет по устройству: каждый выход сам хранит, через кого он идёт, а контекст ограничивает только дозвон.

### Протоколы

Источник — реестры движков, а не README. «Desktop» — программа сама строит такой сервер из ссылок и подписок.

| Протокол | Где сейчас | Desktop |
|---|---|---|
| VLESS (REALITY, Vision, Encryption/ML-KEM, XUDP) | все три | да |
| VMess | все три | да |
| Trojan | все три | да |
| Shadowsocks AEAD / 2022, UoT | все три | да |
| ShadowTLS v1–v3 | sing-box, mihomo | да |
| Hysteria 2 (Salamander, смена портов) | все три | да |
| TUIC v5 (v4 — mihomo) | sing-box, mihomo | да |
| WireGuard | все три | да |
| AmneziaWG 1.x / 2.0 | mihomo | да |
| SOCKS4/4a/5, HTTP(S) | все три | SOCKS5 |
| AnyTLS | sing-box, mihomo | через Clash |
| Snell v1–v6 | sing-box (v4, v6), mihomo | через Clash |
| Hysteria 1 | sing-box, mihomo | через Clash |
| SSH | sing-box, mihomo | через Clash |
| NaiveProxy | sing-box (только Windows, Chromium DLL); mihomo 1.19.36 — на чистом Go | через Clash |
| Sudoku v1; v2 — новое в mihomo 1.19.36 | mihomo | через Clash |
| ShadowsocksR, Mieru, TrustTunnel, ShadowQUIC, gost relay | mihomo | через Clash |
| MASQUE | Xray, mihomo | WARP |
| OpenVPN, OpenConnect | sing-box (OpenVPN ещё и mihomo) | нет |
| Tor | sing-box (нужен внешний `tor`) | нет |
| Tailscale, ZeroTier, EasyTier | mihomo | нет |

Плагины Shadowsocks: obfs, v2ray-plugin, gost-plugin, shadow-tls, restls, jls, kcptun.
Транспорты: TCP (и с HTTP-заголовком), WebSocket, gRPC, HTTPUpgrade, HTTP/2, QUIC (V2Ray), XHTTP (HTTP/1.1, 2, 3), mKCP,
XDRIVE, Mekya (mihomo; в `Protocols()` не указан).
Маскировки Xray (`finalmask`): fragment, noise, header-custom, mkcp-legacy, salamander, sudoku, xdns, xicmp, realm, udphop, xmc,
filter, proxy-protocol; TURN — новое в v26.12.22.
DNS: UDP, TCP, DoT, DoH, DoQ, DoH3, DHCP, hosts, mDNS, FakeIP, системный.
Группы: selector, urltest, balance, балансировщики Xray (random, leastPing, leastLoad).

### Собственные модули

| Модуль | Что делает | Решение |
|---|---|---|
| `unicore` | API библиотеки, управление памятью | сохраняется, меняется то, что под ним |
| `unicore/live.go`, `reload.go` | смена правил, серверов и DNS без остановки TUN | сохраняется; десктоп 2.1 без неё не работает |
| `unblock` | перекраивает первые пакеты TCP к серверу | сохраняется |
| `balance` | все участники работают вместе | сохраняется |
| `dnstt` | туннель через DNS | сохраняется |
| `probe` | самопроверка профилей unblock | сохраняется |

### Что изменилось в новых версиях движков и важно для совместимости

* **Xray v26.12.22.** Удалён вложенный формат `vnext` / `servers` — в том числе у SOCKS и HTTP, которые ядро ещё не переводило.
  В `multiplex` поле `concurrency` стало `maxInnerConns`, старое имя молча игнорируется. Несовместимы со старыми серверами
  новые версии XDRIVE и маскировки XMC. Добавлены TURN, `h2Params` в XHTTP, `maxReuseTimes`.
* **mihomo v1.19.36.** Добавлены NaiveProxy (с UDP поверх TCP) и Sudoku v2 (`server-key`, `udp-mode`, `conns`). В Sudoku v1
  `padding-min` / `padding-max` заменены на `padding-rate`, старые поля молча игнорируются. Snell v6 получил `userkey`,
  gost relay — WebSocket, XHTTP — размер окна приёма, Tailscale — `advertise-tags`.
* **sing-box v1.14.11.** Неизвестные поля в действиях правил маршрутов и DNS теперь ошибка. Удалены службы CCM и OCM. Много
  исправлений: утечки соединений TCP в TUN, WireGuard после сна, переиспользование HTTP/2, зависшие DNS-соединения.

### Zapret сейчас

`winws2.exe` + `cygwin1.dll` + WinDivert + 25 файлов `general*.bat` Flowseal + библиотека Lua. Десктоп разбирает BAT, подставляет
свои списки и запускает процесс. Приёмы, которые в этих стратегиях есть на самом деле:

| Приём | Стратегий из 25 | Что делает |
|---|---|---|
| `fake` | 25 | ложный пакет перед настоящим (TLS, QUIC, STUN, Discord) |
| `multisplit` | 13 | деление ClientHello, в том числе с наложением `seqovl` |
| `hostfakesplit` | 7 | ложное имя сайта между частями настоящего |
| `udplen` | 6 | изменение длины UDP |
| `multidisorder` | 5 (+1 старый вариант) | части в обратном порядке |
| `send`, `quic_upgrade` | по 4 | повтор пакета, смена версии QUIC |
| `fakedsplit`, `syndata`, `tls_client_hello_clone` | по 2 | ложные части, данные в SYN, копия ClientHello |
| `circular` | 1 | смена приёма после неудач |
| `wssize` | профиль YouTube WS | маленькое окно в начале соединения |

Чем ложный пакет портится, чтобы сервер его отбросил: старая метка времени TCP, сдвиг номеров `seq` / `ack`, `ip_id`, TCP MD5.

Подбор (`zapret_auto.go`) уже останавливается на первой стратегии, при которой открылось всё, и помнит её для сети. Но:

* стратегия одна на все сервисы: рабочий результат одного сервиса пропадает, когда ради другого пробуется следующая;
* при каждой попытке процесс перезапускается, и у уже работающих программ рвётся обход;
* решения (что проверять, когда повторять) принимает Desktop, а не ядро;
* проверяется только TCP/HTTPS: голос по UDP подбором не проверяется.

`tgws.go` (Telegram через WebSocket, с запасным путём через Cloudflare) — самостоятельный код внутри Desktop. Его место в ядре.

### Маршруты и DNS сейчас

Правила для sing-box строит Desktop (`logic/singbox.go`, 49 КБ). Порядок: определение протокола → DNS → частные адреса →
исключённые адреса → **программы** → явные домены и адреса → сервисы Zapret → наборы сервисов → остальное. То есть программа
сейчас важнее домена, а в новом задании наоборот; как это меняется, описано в `ARCHITECTURE.md`.
