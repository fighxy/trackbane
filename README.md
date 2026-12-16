# Trackbane

Системный блокер трекеров и телеметрии. Ядро — Rust, UI планируется на GPUI (`gpui-kit`).
Источник данных о трекерах — Ghostery Tracker Database (`data/trackerdb.json`).

> Сборка и тесты на машине, где создавался каркас, **не запускались** (по условию задачи).
> Сетевые проверки DNS-резолверов на этой машине выполнялись (см. раздел «DNS»).

## Статус

| Crate | Назначение |
|---|---|
| `crates/tb-data` | Схема `trackerdb.json`, компиляция в компактный артефакт `TBN1` (postcard), суффиксный поиск доменов (label-aware, от самых специфичных к родительским), метаданные паттернов/категорий/организаций |
| `crates/tb-engine` | Политики `balanced` / `strict`, вердикты по хосту (DNS/SNI) и по URL (adblock-фильтры через `adblock` 0.13.7), объяснение причины (`MatchDetails`, `SkipReason`) |
| `crates/tb-activity` | Журнал активности: агрегация «процесс → адреса», счётчики blocked/allowed, детали адреса, кольцевой буфер последних событий, снапшоты для UI |
| `crates/tb-net` | LAN-safe DNS-фильтрующий прокси (UDP + TCP, `hickory-proto`), каталог резолверов + проверка + выбор для UI, **TUN/SNI-прокси** (`tun`, `tun_win`, `sniff`, `sni`: Wintun + netstack-smoltcp, SNI/HTTP Host sniffing, NAT для UDP, атрибуция процесса), Windows-хелперы: системный DNS (поиск/назначение/сброс), TCP-соединение → PID → процесс |
| `crates/tb-cli` | Бинарь `trackbane`: `convert`, `stats`, `check`, `demo`, `dns-probe`, `tun` |
| `crates/tb-app` | Десктоп-UI на GPUI + `gpui-kit` 1.0.0 (бинарь `trackbane-ui`): экраны Обзор, Процессы, Активность, DNS, Настройки. Демо-события через реальный движок + реальные системные DNS (выбор, проверка, назначение) |

Планируется: подключение live-потока событий из `tb-net::tun` / `tb-net::dns` в UI, трей и
автозапуск, служба Windows, IPv6-туннелирование, MITM-режим для URL-фильтров.

## UI (GPUI): экраны `tb-app`

Запуск (из корня workspace, чтобы нашлась `data/trackerdb.bin`; можно указать `--db <path>`):

```sh
cargo run -p tb-app
cargo run -p tb-app -- --db data/trackerdb.bin
```

- **Обзор** — счётчики заблокировано/разрешено, число процессов, топ процессов, последние события.
- **Процессы** — слева список процессов (`ProcessSummary`: имя, PID, путь к exe, blocked/allowed,
  уникальные адреса, последняя активность); справа по выбранному процессу — его адреса
  (`AddressSummary`: хост, последнее действие, счётчики, трекер/категория/организация, домен или
  фильтр, причина разрешения, порты, IP, источник перехвата, последний URL).
- **Активность** — лента последних событий с фильтром «только заблокированные».
- **DNS** — реальные данные этой машины: текущий адаптер и его DNS; список резолверов (системные,
  встроенные, свои) с отметкой «Использовать» для upstream-цепочки Trackbane DNS; «Проверить» /
  «Проверить все» (статус и задержка по UDP/53); «Назначить» (прописать резолвер в системе),
  «Назначить Trackbane DNS (127.0.0.1)», «Сбросить на DHCP»; добавление своего DNS по IP.
  Изменение DNS требует прав администратора — ошибка показывается в строке статуса.
- **Настройки** — переключение профиля Balanced/Strict и категорий блокировки; демо-данные
  пересчитываются движком.

Данные о процессах/событиях в UI пока демонстрационные (генерируются через реальный `tb-engine`
при старте и при смене политики). DNS-экран работает с настоящей системой. Подключение живого
потока `RequestEvent` из `tb-net::tun` / `tb-net::dns` — следующий шаг.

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
   попали в TUN.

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
лицензии и README; создаёт ярлыки в меню «Пуск» и (опционально) на рабочем столе.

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

# 4. Демо-отчёт «процесс → адреса» (то, что будет показывать UI)
cargo run -p tb-cli -- demo
cargo run -p tb-cli -- demo --json

# 5. Проверка системных и встроенных DNS-резолверов (UDP/53) на этой машине
cargo run -p tb-cli -- dns-probe
cargo run -p tb-cli -- dns-probe --domain ya.ru --timeout-ms 2000

# 6. TUN/SNI режим (Windows, запуск из консоли с правами администратора)
cargo run -p tb-cli -- tun --wintun-dll C:\path\to\wintun.dll
```

Команды `stats`, `check`, `demo` по умолчанию читают `data/trackerdb.bin`, поэтому запускать их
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

- `tb-activity` хранит агрегаты в памяти (ring buffer); персистенция в SQLite — позже.
- `tb-app` показывает демо-события (через реальный движок), живой поток из TUN/DNS-прокси в UI
  ещё не подключён; `tun` печатает события в консоль. Экраны требуют сборки с `gpui-kit = 1.0.0`
  (тянет `gpui 0.3.0`).
- TUN/SNI: туннелируется только IPv4 (IPv6 идёт напрямую и не фильтруется); QUIC (UDP/443) по
  умолчанию отбрасывается; path-фильтры trackerdb в SNI-режиме не применяются (нужен MITM);
  DNS-прокси не стартует автоматически вместе с `tun` (DNS-фильтрация — отдельный шаг).
- TUN-режим требует прав администратора и `wintun.dll`; при аварийном завершении процесса
  (не через `Ctrl+C`/штатный shutdown) маршруты `/1` могут остаться в таблице до перезагрузки
  или ручного удаления.
- DNS-прокси форвардит на обычный UDP/53/TCP/53; DoH/DoT-клиент — возможное расширение
  (результаты проверки показывают, какие шифрованные резолверы доступны).
- Назначение DNS использует PowerShell `Set-DnsClientServerAddress` и требует прав администратора.
- **Лицензии:** код Trackbane — MIT (`LICENSE`). Данные `data/trackerdb.json` (и собранный из
  них `trackerdb.bin`) — Ghostery Tracker Database, CC-BY-NC-SA-4.0 (некоммерческое использование,
  атрибуция Ghostery; подробности в `data/README.md`). `adblock` — MPL-2.0, `wintun.dll`
  распространяется по собственной лицензии из архива wintun.net (`WINTUN-LICENSE.txt`).
