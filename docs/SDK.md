# Go SDK

```bash
go get github.com/parewes/uniconnect-core/v2
```

Пока версия 2.1.0 не выпущена, пакеты ниже есть только в ветке `native-2.1`.

| Пакет | Зачем |
|---|---|
| `native` | ядро целиком: конфиг, туннель, прокси, правила, DNS, группы, API |
| `subscription` | ссылки, подписки и файлы `.ovpn` → серверы |
| `uni/config` | один сервер без ядра: `Server.Build` |
| `uni/route` | правила отдельно: `route.New`, `Table.Explain`, каталог сервисов |
| `uni/adaptive` | обход блокировок отдельно |

Профиль выбирается тегом сборки вашей программы: `-tags lite`, `-tags full`, без тега — Lite Adaptive. cgo не нужен.

## Запуск

```go
core, err := native.New(native.Options{
    Config: config,       // версия 3 или конфиг Desktop
    Dir:    dataDir,      // драйверы, списки, память модуля adaptive
    Memory: native.MemoryOptions{Keep: true}, // не менять сборщик мусора вашей программы
})
if err != nil {
    return err // конфиг неверен, ничего не запущено
}
if err := core.Start(); err != nil {
    return err // порт занят, нет прав на туннель; всё уже закрыто
}
defer core.Close() // убирает туннель, маршруты и фильтры; можно вызвать дважды
```

`native.Check(config)` проверяет конфиг и ничего не открывает.

Память: без `Keep` ядро само настраивает сборщик мусора процесса. Это правильно для отдельной программы и неожиданно внутри чужой.

## На ходу

```go
err := core.Reload(newConfig)
var restart *native.RestartError
switch {
case errors.As(err, &restart): // изменился сам туннель или адрес API: нужен новый Core
case err != nil:               // конфиг неверен, действует прежний
}
```

`Reload` закрывает только те соединения, чей путь изменился. `Renew` вдобавок открывает заново соединения с серверами.

| Метод | Что даёт |
|---|---|
| `Explain(route.Conn) (Explanation, error)` | куда пойдёт соединение и почему |
| `Measure(ctx, way, link, count, timeout) (*Measured, error)` | задержки по отдельности, см. [API.md](API.md#задержки) |
| `Dialer(id) (uni.Dialer, error)` | ходить через сервер или группу из своей программы, мимо правил |
| `Choose(group, member) error` | выбрать участника группы |
| `Status() State` | версия, профиль, серверы, предупреждения, счётчики |
| `Engines() []ServerEngine` | серверы конфига; `Why` — почему сервер нельзя использовать |
| `Adaptive() any`, `Adapt(ctx, service) error` | состояние модуля и новый поиск |
| `ChangeAdaptive(id, tag, off) error`, `DropAdaptive(id) error` | свои приёмы: имя, выключить, удалить |
| `native.Protocols(all) []Protocol` | реестр протоколов этой сборки или всех |

Все методы можно вызывать из разных горутин.

## Через сервер без туннеля

```go
d, err := core.Dialer("nl")
client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
    to, err := uni.ParseTarget(address)
    if err != nil {
        return nil, err
    }
    return d.DialTCP(ctx, to) // имя сайта узнаёт сервер
}}}
```

Контекст ограничивает только открытие соединения; само оно живёт до `Close`.

## Импорт

```go
answer := subscription.Import(subscription.Request{ID: "sub1", Text: text, Many: true})
answer.OnlyUsable() // убрать то, чего нет в этом профиле; причины — в answer.Warnings
```

Понимаются ссылки, base64, Clash YAML, JSON sing-box и Xray, `.ovpn`. Скачивать подписку — дело вашей программы. `ID` сервера получается
из его содержимого, а не из имени и места в списке, поэтому переживает переименование.

## Обещания

* Ошибка в конфиге видна в `New` или `Check`, а не потом.
* Поле, которого ядро не знает, — ошибка или предупреждение, но не молчание.
* Два ядра в одном процессе друг другу не мешают; туннель и модуль `adaptive` при этом имеет смысл держать в одном.
* Внутренние пакеты (`uni/tlsx`, `uni/stream`, `uni/proto/…`) могут меняться без предупреждения.
