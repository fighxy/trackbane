<p align="center"><img src="assets/logo.svg" width="112" alt="Trackbane logo"></p>

# Trackbane

Системный блокер трекеров и телеметрии для Windows. Ядро — Rust, UI — GPUI (`gpui-kit`).
Источник данных о трекерах — Ghostery Tracker Database (`data/trackerdb.json`).

> Сборка, тесты и упаковка выполняются в GitHub Actions (`.github/workflows/ci.yml`); готовые
> сборки — в [Releases](https://github.com/fighxy/trackbane/releases). Сетевые проверки
> DNS-резолверов на машине разработки выполнялись (см. раздел «DNS»).

## Статус (v0.3.3)

| Crate | Назначение |
|---|---|
| `crates/tb-data` | Схема `trackerdb.json`, компиляция в компактный артефакт `TBN1` (postcard), суффиксный поиск доменов (label-aware, от самых специфичных к родительским), метаданные паттернов/категорий/организаций |
| `crates/tb-engine` | Политики `balanced` / `strict`, вердикты по хосту (DNS/SNI) и по URL (adblock-фильтры через `adblock` 0.13.7), объяснение причины (`MatchDetails`, `SkipReason`); встроенные списки телеметрии Windows/Office (44 правила) и российских трекеров/счётчиков (109 правил), эвристики подозрительных запросов (`heuristics`), пользовательские правила (`CustomRules`) |
| `crates/tb-activity` | Журнал активности: агрегация «процесс → адреса», счётчики blocked/allowed, детали адреса, кольцевой буфер последних событий, снапшоты для UI |
| `crates/tb-net` | LAN-safe DNS-фильтрующий прокси (UDP + TCP, `hickory-proto`), каталог резолверов + проверка + выбор для UI, **TUN/SNI-прокси** (`tun`, `tun_win`, `sniff`, `sni`: Wintun + netstack-smoltcp, SNI/HTTP Host sniffing, NAT для UDP, атрибуция процесса), Windows-хелперы: системный DNS (поиск/назначение/сброс), TCP-соединение → PID → процесс |
| `crates/tb-cli` | Бинарь `trackbane`: `convert`, `stats`, `check`, `dns-probe`, `tun` |
| `crates/tb-app` | Десктоп-UI на GPUI + `gpui-kit` 1.0.0 (бинарь `trackbane-ui`): экраны Обзор, Процессы, Активность, Аналитика, DNS, Настройки; **реальная защита**: кнопка «Включить/Выключить защиту» (DNS-прокси на 127.0.0.1:53 + переключение DNS + TUN/SNI при наличии Wintun и прав администратора), живые события, восстановление DNS при выходе/аварии, очередь подозрительных запросов и пользовательская база правил. Демо-режим удалён |

Планируется: трей и автозапуск, служба Windows, IPv6-туннелирование, MITM-режим для
URL-фильтров, сохранение истории в SQLite.

## UI (GPUI): экраны `tb-app`

Запуск (из корня workspace или из папки установки; `data/trackerdb.bin` ищется рядом с exe и в
`data/`; можно указать `--db <path>`):

```sh
cargo run -p tb-app
trackbane-ui.exe --db data/trackerdb.bin
trackbane-ui.exe --no-tun            # только DNS-режим
trackbane-ui.exe --wintun-dll C:\path\to\wintun.dll
```

Приложение перезапускается с повышением прав (запрос UAC при старте) — права администратора нужны
для смены системного DNS и TUN/SNI. Минимальный размер окна — 1040×680.

- **Защита (кнопка на «Обзоре»)** — «Включить защиту» / «Выключить защиту»:
  - запускается DNS-фильтрующий прокси `tb-net::dns` на `127.0.0.1:53` (UDP + TCP) с upstream-ами
    из выбранных на вкладке DNS резолверов;
  - системный DNS активного адаптера переключается на `127.0.0.1` (исходные серверы
    запоминаются в `%LOCALAPPDATA%\Trackbane\dns_backup.txt`);
  - если доступны `wintun.dll`, IPv4 default route и права администратора, автоматически
    поднимается TUN/SNI (`Wintun` + маршруты `/1` + LAN-bypass + `tb-net::tun`) с атрибуцией
    процессов; если TUN недоступен — защита работает в DNS-режиме и показывает причину;
  - события обоих прокси в реальном времени поступают в «Процессы» и «Активность»;
  - при выключении, выходе из приложения или смене политики DNS восстанавливается, маршруты
    снимаются, адаптер Wintun останавливается; после аварийного завершения DNS восстанавливается
    при следующем запуске.
- **Обзор** — статус защиты, счётчики заблокировано/разрешено, число процессов, топ процессов,
  последние события.
- **Процессы** — слева список процессов (`ProcessSummary`: имя, PID, путь к exe, blocked/allowed,
  уникальные адреса, последняя активность); справа по выбранному процессу — его адреса
  (`AddressSummary`: хост, последнее действие, счётчики, трекер/категория/организация, домен или
  фильтр, причина разрешения, порты, IP, источник перехвата, последний URL). DNS-события
  показываются как процесс «DNS-клиент» (DNS-запросы не привязаны к процессу).
- **Активность** — живая лента событий (показываются последние 200, в памяти хранится до 2000),
  фильтр «только заблокированные», кнопка «Очистить историю».
- **Аналитика** — встроенные списки (телеметрия Windows/Office и российские трекеры/счётчики) с
  переключателями, живая очередь подозрительных неизвестных запросов (эвристики по имени хоста
  и URL: риск, признаки, процессы, счётчик, время) с кнопками «Блокировать» / «Разрешить»,
  ручное добавление домена/URL в пользовательскую базу, список пользовательских правил и путь к
  `rules.json` (см. раздел «Встроенные списки, эвристики и пользовательская база»).
- **DNS** — текущий адаптер и его DNS; список резолверов (системные, встроенные, свои) с отметкой
  «Использовать» для upstream-цепочки; «Проверить» / «Проверить все» (статус и задержка по UDP/53);
  «Назначить» / «Назначить Trackbane DNS (127.0.0.1)» / «Сбросить на DHCP» (недоступны, пока
  защита активна); добавление своего DNS по IP.
- **Настройки** — профиль Balanced/Strict, встроенные списки блокировки (телеметрия
  Windows/Office и российские трекеры/счётчики), категории блокировки Ghostery (названия
  категорий локализованы; при активной защите смена политики перезапускает её с новым движком),
  а также раздел «Логи» с кнопками открытия файла/папки логов.

### Логи

Приложение пишет файловый лог в `%LOCALAPPDATA%\Trackbane\logs\trackbane.log` (при размере
больше 2 МБ ротируется в `trackbane.log.1`): запуск и статус прав администратора, выбор
адаптера и upstream-ов, шаги запуска DNS-прокси и переключения DNS, попытка и результат
TUN/SNI (включая текст ошибок Wintun/маршрутов/PowerShell), остановка и восстановление DNS,
смена политики, изменения пользовательских правил (`rules.json`), ошибки операций и паники,
а также диагностика TUN каждые 5 секунд:
`TUN stats: tcp accepted=… relayed=… blocked=… self_loops=… rejected=… active=… | udp datagrams=… self_loops=… quic_dropped=… rejected=… | ipv6_dropped=…`
и предупреждения о высокой частоте событий. Открыть лог можно из «Настроек» → «Логи».

TUN-прокси обрабатывает только IPv4: IPv6 намеренно идёт напрямую и не туннелируется, а
не-IPv4 пакеты, попавшие в TUN (например, link-local DNS-запросы Windows к `fe80::1` с адреса
TUN-адаптера), отбрасываются на входе (`ipv6_dropped`). Их IPv6 NAT зацикливался сам на себя
через link-local маршрут TUN-адаптера, заполнял диапазон эфемерных портов (16k сокетов) и
приводил к росту памяти и нагрузки.

Защита от петли TUN: все исходящие сокеты прокси (TCP и UDP) привязываются к явному локальному
порту и регистрируются до `connect`/`send`; на Windows они дополнительно привязываются к
физическому интерфейсу (`IP_UNICAST_IF`). Если такое соединение или датаграмма всё же попали в
TUN, они отбрасываются (счётчики `tcp_self_loops` / `udp_self_loops`), а не релеятся повторно.
DNS-прокси также привязывает upstream-сокеты к физическому интерфейсу, чтобы его запросы не
проходили через TUN.

Ресурсы TUN ограничены: не более 1024 одновременных TCP-соединений (`rejected` в `tcp`) и
2048 UDP-сессий (`rejected` в `udp`), буфер приёма UDP-сессии — 4 КиБ, окно TCP в
пользовательском стеке — 128 КиБ на направление (около 512 КиБ на соединение). В «Активности»
показываются последние 200 событий (в памяти хранится до 2000).

### Встроенные списки, эвристики и пользовательская база (v0.3.0)

**Телеметрия Windows и Office.** Ghostery trackerdb не содержит ключевых конечных точек
телеметрии Windows, поэтому в `tb-engine::telemetry` добавлен встроенный список из 44 правил
(по умолчанию включён, переключается в «Настройках» и «Аналитике»):
`events.data.microsoft.com` (v10/browser/mobile/eu-v10/…), `vortex(-win).data.microsoft.com`,
`settings(-win).data.microsoft.com`, `telemetry.microsoft.com`, `watson.*`,
`feedback.windows.com`, `pipe.aria.microsoft.com` (OneCollect/ARIA),
`dc/in.applicationinsights.*`, `nexus.officeapps.live.com`, `*-telemetry.officeapps.live.com`,
`logs.appsource.microsoft.com`, `collector.azure.microsoft.cloud` и др. Список не затрагивает
Центр обновления Windows, активацию, Store, вход в учётную запись, `www.microsoft.com`, NCSI
(`msftconnecttest.com`/`msftncsi.com`) и Defender/SmartScreen. Блокировка работает в DNS-режиме
(NXDOMAIN) и в TUN/SNI (соединение обрывается до обращения к серверу). IP-литералы, DoH/DoT и
трафик без раскрытия имени хоста (SNI/HTTP Host) не перехватываются.

**Российские трекеры и счётчики.** Исследование популярных RU-сервисов слежения показало, что
база Ghostery покрывает только часть из них на уровне доменов: под `balanced` блокируются
`mc.yandex.ru`, `an.yandex.ru`, `bs.yandex.ru`, `awaps.yandex.ru`, `yandexadexchange.net`,
`adfox.ru`, `adriver.ru`, `top100.ru`, `tns-counter.ru`, `smi2.ru/.net`, `relap.io`,
`begun.ru`, `dsp-rambler.ru`, `directadvert.ru`, `marketgid.com`, `hotlog.ru`, `openstat.net`,
`spylog.ru`, `retailrocket.*` и др. При этом многие ключевые адреса отсутствуют в доменном
индексе или есть только в URL-фильтрах `$3p`, которые не срабатывают при DNS/SNI-фильтрации:
`top.mail.ru`, `top-fwz1.mail.ru`, `counter.mail.ru`, `ads.vk.com`, `pixel.vk.com`,
`vk-analytics.com`, `appmetrica.yandex.ru`, `yandexmetrica.com`, `metrika.yandex.ru`,
`yabs.yandex.ru`, `matchid.adfox.yandex.ru`, `target.my.com`, `mytracker.*`, `counter.yadro.ru`,
`counter.rambler.ru`, `mediascope.net`, `soloway.ru`, `rutarget.com`, `getintent.com`,
`calltouch.ru`, `roistat.com`, `carrotquest.ru`, `apptracer.ru` (Tracer от VK — SDK сбора ошибок,
профилирования и телеметрии мобильных приложений, эндпоинт `sdk-api.apptracer.ru`) и др. Для них
добавлен встроенный список `tb-engine::ru_trackers` из 109 правил (по умолчанию включён, отдельный
переключатель).
Список не блокирует порталы и CDN (`yandex.ru`, `vk.com`, `mail.ru`, `ok.ru`, `yastatic.net`,
`userapi.com`, `imgsmail.ru` и т.п.). В профиле `balanced` также исключён `yastatic.net`
(Yandex CDN с картами, капчей и кнопками «Поделиться»), который Ghostery относит к паттерну
`yandex` и без исключения ломал бы загрузку скриптов на многих российских сайтах. Путевые пиксели на общих порталах (`vk.com/rtrg`,
`yandex.ru/clck/...`, `yandex.ru/metrika/...`, `mail.ru/pixel/...`) на уровне DNS/SNI без
поломки самих сайтов не блокируются — нужен MITM-режим или пользовательское правило.

При подготовке списка изучены публичные списки на GitHub: `easylist/ruadlist`
(`advblock/adservers.txt` ~7,8 тыс. правил, `thirdparty.txt`, `specific_block.txt`),
`ElkyBoy/ruadlist-pihole` (`adservers_pihole.txt`), `katermuke/russian-ads-aggressive`,
`rublevskiy-anton/adshosts`; для телеметрии Windows — `crazy-max/WindowsSpyBlocker` (MIT).
В репозиторий списки не копировались целиком: встроенные правила — курированная выборка
трекерных/счётчиковых/рекламных хостов.

**Эвристики и пополнение базы в реальном времени.** `tb-engine::heuristics` оценивает каждый
неизвестный (нет совпадения в базе/списках/правилах) разрешённый хост по словарю сильных и
слабых признаков в метках домена и в URL: `analytic*`, `telemetry`, `metrika/metrica`,
`track*`, `mytracker`, `mytarget`, `mediascope`, `adfox`, `adriver`, `advertis*`, `pixel`,
`beacon`, `collect*`, `metric(s)`, `stat(s)`, `counter(s)`, `event(s)`, `data`, `log(s)`,
`gtag/gtm`, `utm_`, `gclid`, `fbclid`, `_ga` и др. (порог 35 баллов; сильный признак даёт 45,
высокоточный токен 35, слабый 20, маркер URL 20). В DNS-режиме в очередь и ленту пропускаются
заблокированные, известные трекеры и подозрительные неизвестные хосты; в TUN/SNI анализируются
все опознанные соединения. Вкладка «Аналитика» показывает живую очередь кандидатов (риск,
признаки, процессы, счётчик, время) с кнопками «Блокировать» / «Разрешить», ручным добавлением
домена или URL и списком пользовательских правил.

Пользовательские правила хранятся в `%LOCALAPPDATA%\Trackbane\rules.json` (`blocked` /
`allowed`, JSON), нормализуются в lowercase-суффиксы, применяются в DNS и TUN/SNI сразу (при
активной защите она перезапускается с новым движком) и имеют приоритет над встроенными списками
и Ghostery: при совпадении нескольких суффиксов побеждает более длинный, при равенстве —
разрешение. Разрешающее правило отключает и доменные, и URL-фильтры для хоста. Пример:

```json
{
  "blocked": ["analytics.example.com", "tracker.example.org"],
  "allowed": ["telemetry.transcend.io"]
}
```

CLI: `trackbane check v10.events.data.microsoft.com top.mail.ru` показывает блокировку
встроенными списками; `--no-windows-telemetry` отключает список телеметрии Windows при проверке.

## Что показываем пользователю (процессы и адреса)

`tb-activity` уже отдаёт данные в том виде, в котором их будет рисовать GPUI-приложение:

- **Список процессов** (`ProcessSummary`): имя образа (`chrome.exe`), PID, путь к exe, сколько
  запросов заблокировано и разрешено, число уникальных адресов, время последней активности.
- **Адреса процесса** (`ActivityStore::addresses(name, pid)` → `AddressSummary`): для каждого
  хоста — счётчики blocked/allowed, последнее действие, последний полный URL (если известен),
  порты, удалённые IP (до 8 на адрес), источник перехвата (`dns` / `sni` / `http` / `https_mitm`),
  трекер (паттерн, категория, организация), сработавший домен или фильтр, причина разрешения
  (категория не блокируется / домен исключён профилем).
- **Лента последних событий** (`RequestRecord`): id, время, процесс, хост/URL, вердикт, детали.
- **Снапшот** (`ActivitySnapshot`) — всё перечисленное одним сериализуемым значением для UI.

Атрибуция процесса появится в connection-level режиме (TUN/SNI + `tb_net::windows::connection_process`
через `GetExtendedTcpTable`). DNS-запросы приходят от службы DNS Client, а не от приложения,
поэтому DNS-события (`DnsProxyEvent`) процесс не указывают — это ограничение DNS-режима.

## DNS: выбор, проверка и назначение резолверов

`tb-net::upstreams` содержит всё для экрана «DNS» в UI:

- `ResolverCatalog` — список для отображения: `system` (текущие DNS Windows), `builtin:*`
  (встроенные публичные резолверы), `custom:*` (резолверы пользователя, `make_custom_resolver`).
- `probe_catalog(catalog, domain, timeout, only_ids)` → `Vec<ResolverProbe>` — кнопка
  «Проверить»: параллельная проверка A-запросом по UDP/53, статус, задержка в мс, текст ошибки.
- `DnsSelection { selected_ids, custom, include_fallbacks }` — сохранённый выбор в приоритетном
  порядке; `selection.upstreams(system_dns)` собирает список upstream-серверов для прокси
  (выбранные первыми, затем встроенные fallback-ы; loopback и дубликаты отбрасываются).
- `tb_net::windows` — кнопка «Назначить»: `primary_adapter()`, `discover_system_dns()`,
  `assign_system_dns(if_index, &[IpAddr])`, `reset_system_dns(if_index)`. Назначение идёт через
  `Set-DnsClientServerAddress` (PowerShell, нужны права администратора; ошибки возвращаются
  текстом). Сценарий «через Trackbane»: запомнить `discover_system_dns()` как upstream,
  назначить адаптеру `127.0.0.1`, поднять `DnsProxy` на `127.0.0.1:53`; при выключении —
  `reset_system_dns` или назначить выбранный DNS напрямую.

### Встроенные резолверы и результаты проверки на этой машине (без VPN, 2026-12-16)

Система: Ethernet, DNS `8.8.8.8`, `8.8.4.4` (+ link-local IPv6 `fe80::1` — пропускается при
форвардинге). Тестовый домен `example.com`, таймаут 3 с.

| Резолвер | Адрес | UDP/53 | TCP/53 | DoH | DoT | Примечание |
|---|---|---|---|---|---|---|
| Yandex DNS (basic) | `77.88.8.8` | OK ~156 мс | OK ~119 мс | — | OK ~157 мс | сначала в списке fallback |
| Cloudflare | `1.1.1.1` | OK ~150 мс | OK ~97 мс | OK ~234 мс | таймаут | `1.0.0.1` тоже OK |
| Google | `8.8.8.8` | OK ~185 мс | OK ~138 мс | OK ~440 мс | OK ~228 мс | текущий системный DNS |
| Quad9 | `9.9.9.9` | OK ~221 мс | OK ~240 мс | HTTP 505 | OK ~370 мс | `149.112.112.112` тоже OK |
| OpenDNS | `208.67.222.222` | OK ~169 мс | — | OK ~313 мс | — | TCP/DoT не проверялись |
| AdGuard DNS unfiltered | `94.140.14.140` | OK ~180 мс | таймаут | таймаут | таймаут | `94.140.14.141` не отвечает по UDP |
| AdGuard DNS default | `76.76.2.0`/`76.76.10.0` | OK ~165 мс | — | OK ~317 мс | — | фильтрует на своей стороне, как upstream не берём |

Вывод: текущие `8.8.8.8`/`8.8.4.4` работают. Порядок встроенных fallback-ов:
`77.88.8.8` (Yandex, локальный и быстрый) → `1.1.1.1` → `8.8.8.8` → `9.9.9.9` →
`208.67.222.222` → `94.140.14.140`. Прокси сначала использует DNS, найденные в системе
(`DnsSelection::default()` = `["system"]` + fallback-ы), поэтому поведение и локальные имена не
меняются. Если позже добавить шифрованные upstream-ы: из DoT здесь работают Yandex, Google,
Quad9 (Cloudflare :853 — таймаут); из DoH — Cloudflare, Google, OpenDNS.

## TUN/SNI: системный перехват

`tb-net::tun` (платформенно-независимое ядро) + `tb-net::tun_win` (Wintun + маршруты) + `tb-net::sniff`:

1. **Wintun-адаптер** `Trackbane` (IP `10.255.0.1/30`, MTU 1500): создаётся/открывается через
   подписанный `wintun.dll` с <https://www.wintun.net/>, пакеты читаются/пишутся в отдельных потоках.
2. **Маршруты** (`plan_routes`, `apply_routes`, `RouteGuard`): `0.0.0.0/1` и `128.0.0.0/1` идут в
   TUN; приватные диапазоны (`10/8`, `100.64/10` (CGNAT/Tailscale), `172.16/12`, `192.168/16`)
   возвращаются на физический адаптер через исходный шлюз, а `169.254/16`, `224/4`,
   `255.255.255.255/32` — on-link на физический адаптер. Маршруты снимаются автоматически при
   drop `RouteGuard`. **IPv6 не туннелируется** и остаётся напрямую (LAN/v6 не затрагиваются).
3. **netstack-smoltcp** превращает IP-пакеты в TCP-потоки и UDP-датаграммы (ICMP echo отвечает сам).
4. **TCP**: при подключении определяется процесс (`GetExtendedTcpTable` по локальному адресу
   клиента и исходному адресу назначения → PID → имя/exe), затем читается префикс клиента
   (`sniff_stream`): TLS `ClientHello` → SNI, HTTP-запрос → заголовок `Host`. Хост проверяется
   движком: заблокированный поток закрывается **до** открытия соединения с сервером; разрешённый
   (или неопознанный) релеится на реальный адрес с сохранением прочитанного префикса.
   Каждое опознанное соединение даёт `RequestEvent` (`CaptureSource::Sni` / `Http`).
5. **UDP** NAT-форвардится через эфемерные сокеты (игры, звонки и т.п. работают). Внешний
   UDP/443 (QUIC) по умолчанию отбрасывается, чтобы браузеры уходили на TCP/TLS, где SNI виден
   (`--allow-quic` отключает). DNS-запросы, ушедшие в TUN, тоже форвардятся как UDP.
6. **Защита от петли маршрутов**: исходящие сокеты прокси на Windows привязываются к физическому
   интерфейсу через `IP_UNICAST_IF` (`TunProxyConfig::bypass_if_index`), иначе они бы снова
   попали в TUN. Дополнительно все исходящие TCP/UDP-сокеты прокси (включая IPv6-ветку) биндятся
   на известный локальный порт и регистрируются до `connect`/`send` — зациклившаяся датаграмма
   или SYN отбрасываются. Пакеты не-IPv4 отбрасываются на входе TUN-прокси; DNS-прокси привязывает
   свои upstream-сокеты к физическому интерфейсу. Число одновременных TCP-релеев (1024) и
   UDP-сессий (2048) ограничено, буферы уменьшены.

Запуск для проверки (нужны права администратора и `wintun.dll`):

```sh
trackbane tun --wintun-dll C:\path\to\wintun.dll
# только заблокированные, без QUIC-блокировки, без установки маршрутов:
trackbane tun --wintun-dll ... --blocked-only --allow-quic --no-routes
```

Остановка по `Ctrl+C`: прокси завершается, маршруты удаляются, адаптер останавливается.
В SNI-режиме действуют доменные правила и категории; path-фильтры (`||host/path`) требуют MITM.

## LAN: чтобы локальная сеть и связь с другими ПК не страдали

- **DNS**: локальные имена никогда не фильтруются и не блокируются — односоставные имена
  (`router`, `DESKTOP-ABC`), суффиксы `.local`, `.localhost`, `.localdomain`, `.lan`, `.home`,
  `.home.arpa`, `.internal`, `.intranet`, `.corp`, `.private` и reverse-зона `.arpa`
  (`in-addr.arpa`, `ip6.arpa`) всегда уходят к upstream без изменений (`tb_net::bypass`).
  Upstream-ы по умолчанию — системные DNS (роутер/LAN-сервер идут первыми), loopback исключён.
- **TUN-маршруты**: все LAN/link-local/multicast/broadcast-префиксы из `plan_routes` идут мимо
  туннеля (см. выше), IPv6 не туннелируется вовсе; списки диапазонов — `tb_net::bypass`
  (`LAN_BYPASS_V4`, `LAN_BYPASS_V6`).
- **Вторая линия защиты в прокси**: если пакет к LAN-адресу всё же попал в стек, TCP-поток
  релеится без sniffing/фильтрации/событий, UDP — NAT-форвардится; `should_intercept_destination`
  пропускает только внешние адреса.
- **Входящие соединения** из LAN не перехватываются: DNS-прокси слушает только loopback, TUN
  обрабатывает только исходящие пакеты, попавшие в адаптер; в системе ничего не меняется без
  явных вызовов `assign_system_dns` / `apply_routes`.

## Релизы и установщик

GitHub Actions (`.github/workflows/ci.yml`) на каждый push/PR собирает workspace, гоняет тесты и
пакует Windows-установщик Inno Setup (`installer/trackbane.iss`); на теге `v*` установщик
публикуется в GitHub Releases (`Trackbane-Setup-<version>.exe`).

Установщик кладёт в `%ProgramFiles%\Trackbane`: `trackbane-ui.exe`, `trackbane.exe`, `wintun.dll`
(подписанный с wintun.net), `data/trackerdb.bin` (собирается в CI командой `trackbane convert`),
лицензии и README; создаёт ярлыки в меню «Пуск» и (опционально) на рабочем столе. Иконка
приложения и установщика генерируется скриптом `scripts/make_icon.py` (исходник — `assets/logo.svg`).

**Установка обновления поверх запущенного Trackbane.** Установщик Inno Setup через Windows
Restart Manager штатно закрывает `trackbane-ui.exe` перед заменой файлов. В логе это выглядит как
`application shutting down (window closed, installer Restart Manager, or OS session end)` →
`stopping protection` → `DNS restored` (без строки `protection disabled from UI`); DNS и маршруты
TUN при этом восстанавливаются, а после установки приложение нужно запустить заново. Это не
падение: при реальном крахе или панике строка `application shutting down` в логе отсутствует
(паника пишется как `panic: ...`, а аварийное завершение — как отсутствие штатной остановки).

## Сборка и запуск (на машине разработчика)

```sh
cargo build --workspace
cargo test --workspace

# 1. Скомпилировать артефакт из trackerdb.json
cargo run -p tb-cli -- convert data/trackerdb.json -o data/trackerdb.bin --source-version 1.0.992

# 2. Статистика базы
cargo run -p tb-cli -- stats

# 3. Проверка хостов и URL (профиль по умолчанию — balanced)
cargo run -p tb-cli -- check www.google.com mc.yandex.ru analytics.google.com doubleclick.net "https://yandex.ru/clck/click?x=1"

# профиль strict, добавление/снятие категории, JSON
cargo run -p tb-cli -- check --profile strict google.com
cargo run -p tb-cli -- check --block-category social_media vk.com
cargo run -p tb-cli -- check --allow-category site_analytics mc.yandex.ru
cargo run -p tb-cli -- check --json mc.yandex.ru

# 4. Проверка системных и встроенных DNS-резолверов (UDP/53) на этой машине
cargo run -p tb-cli -- dns-probe
cargo run -p tb-cli -- dns-probe --domain ya.ru --timeout-ms 2000

# 5. TUN/SNI режим отдельно от UI (Windows, запуск из консоли с правами администратора)
cargo run -p tb-cli -- tun --wintun-dll C:\path\to\wintun.dll
```

Команды `stats` и `check` по умолчанию читают `data/trackerdb.bin`, поэтому запускать их
нужно из корня workspace. Для `check` с URL: `--request-type` (`xhr`, `script`, `image`,
`document`, ...), `--source-url` — first-party контекст для `$3p`/`$1p` (если не задан, запрос
считается сторонним).

## Политика

- Категории по умолчанию: `advertising`, `site_analytics`, `pornvertising`. Остальные
  (`utilities`, `consent`, `customer_interaction`, `hosting`, `social_media`, ...) не блокируются,
  пока их не включить через `--block-category`.
- `balanced`: не блокирует 72 корневых домена крупных сервисов из `BALANCED_EXCLUDED_DOMAINS`
  (`google.*`, `facebook.com`, `yahoo.com`, `yandex.ru`, `ebay.com`, ...), потому что trackerdb
  относит их к org-level паттернам категорий `advertising`/`site_analytics`. Исключение —
  точное совпадение домена: поддомены-трекеры (`analytics.google.com`, `mc.yandex.ru`,
  `ads.yahoo.com`, `adn.ebay.com`) блокируются через собственные записи БД, а URL-фильтры
  (`||yandex.ru/clck/click`) продолжают работать.
- `strict`: блокирует все домены из БД без исключений.
- IDN-хосты не нормализуются — передавайте punycode (`xn--...`).

## Ограничения MVP

- `tb-activity` хранит агрегаты в памяти (ring buffer); персистенция в SQLite — позже. История
  живёт, пока открыто приложение (при выходе события не сохраняются).
- В DNS-режиме события не привязаны к процессу (DNS-запросы идут через системный DNS-клиент) и
  показываются под процессом «DNS-клиент»; для экономии ленты в неё попадают только
  заблокированные запросы и разрешённые известные трекеры.
- TUN/SNI: туннелируется только IPv4 (IPv6 идёт напрямую и не фильтруется); QUIC (UDP/443) по
  умолчанию отбрасывается; path-фильтры trackerdb и путевые пиксели на общих порталах
  (`vk.com/rtrg`, `yandex.ru/clck/...`, `mail.ru/pixel/...`) в SNI-режиме не применяются
  (нужен MITM). Встроенные списки Windows/Office и российских трекеров блокируют только
  перечисленные в них хосты (и их поддомены); IP-литералы и DoH/DoT не перехватываются.
- Встроенные списки — курированные, а не автоматически обновляемые: новые трекеры добавляются
  через вкладку «Аналитика» (кнопка «Блокировать» у подозрительного хоста или ручной ввод) либо
  обновлением списков в новой версии. Список российских трекеров не включает корневые порталы
  и CDN, чтобы не ломать `yandex.ru`, `vk.com`, `mail.ru`, `ok.ru`.
- Приложение запрашивает повышение прав через UAC при старте (если в запросе отказано, работает
  без защиты и показывает ошибку при попытке включить её) и слушает `127.0.0.1:53`; если порт занят
  другим DNS-сервером, защита не включится и покажет ошибку.
- При аварийном завершении (например, снятие процесса через Task Manager) DNS восстановится при
  следующем запуске Trackbane; маршруты TUN добавляются в `ActiveStore` (не сохраняются между
  перезагрузками) и в таком случае могут остаться активными до перезагрузки или ручного удаления
  (`Remove-NetRoute -DestinationPrefix 0.0.0.0/1 -InterfaceIndex <ifIndex> -Confirm:$false`).
- Маршруты и смена DNS выполняются через PowerShell (`New-NetRoute`/`Remove-NetRoute`,
  `Set-DnsClientServerAddress`) — на системах с отключённым/ограниченным PowerShell это не сработает.
- DNS-прокси форвардит на обычный UDP/53/TCP/53; DoH/DoT-клиент — возможное расширение
  (результаты проверки показывают, какие шифрованные резолверы доступны).
- Назначение DNS использует PowerShell `Set-DnsClientServerAddress` и требует прав администратора.
- Экраны требуют сборки с `gpui-kit = 1.0.0` (тянет `gpui 0.3.0`).
- **Лицензии:** код Trackbane — MIT (`LICENSE`). Данные `data/trackerdb.json` (и собранный из
  них `trackerdb.bin`) — Ghostery Tracker Database, CC-BY-NC-SA-4.0 (некоммерческое использование,
  атрибуция Ghostery; подробности в `data/README.md`). `adblock` — MPL-2.0, `wintun.dll`
  распространяется по собственной лицензии из архива wintun.net (`WINTUN-LICENSE.txt`).
