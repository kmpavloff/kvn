# Интерфейс ядра для приложения

Справочник по интерфейсу Go-ядра (`core/`), которым пользуется приложение (M2.3, `docs/M2.md`, раздел 4). Тест `TestCoreAPIDoc` (`core/kvncore`) падает, если зарегистрированный метод, тип события или код ошибки не описан здесь.

## 1. Две поверхности

| Пакет | Сборка | Где используется | Что умеет |
|---|---|---|---|
| `core/kvncore` | `build/mobile/kvn.aar`, `build/mobile/Kvn.xcframework` | процесс приложения (Android — также `VpnService`) | всё: админ, клиент, VPN |
| `core/kvntunnel` | `build/mobile/KvnTunnel.xcframework` | Network Extension на Apple | только `vpn.*` (кроме `vpn.config`), `core.*`, `operation.*` |

Обе поверхности устроены одинаково: один вызов `Call(method, requestJSON) → responseJSON` и один поток событий. `kvntunnel` не содержит кода админа, SSH, установки серверов и приглашений.

Сборка: `make android`, `make apple` (`make mobile` — обе). gomobile и gobind закреплены как инструменты в `core/go.mod` и собираются в `build/tools`.

### 1.1 Экспортируемые типы

`kvncore` (Java: пакет `kvncore`; Objective-C/Swift: префикс `Kvncore`):

```
Open(configJSON string, storageKey []byte, listener EventListener) (*Core, error)
  Java:  Kvncore.open(String, byte[], EventListener) throws Exception
  Swift: KvncoreOpen(_:_:_:_:) -> KvncoreCore?   (NSError**)
(*Core).Call(method, requestJSON string) string
(*Core).SetSocketProtector(p SocketProtector)    // Android: VpnService.protect (приложение kvn не использует, см. vpn.start)
(*Core).Close()
Version() string
interface EventListener   { OnEvent(eventJSON string) }
interface SocketProtector { Protect(fd int32) bool }
константы Code* — часть кодов ошибок (строки)
```

`kvntunnel` (Swift: префикс `Kvntunnel`):

```
NewTunnel(listener EventListener) *Tunnel       // Swift: KvntunnelNewTunnel(_:)
(*Tunnel).Call(method, requestJSON string) string
(*Tunnel).Close()
Version() string
interface EventListener { OnEvent(eventJSON string) }
```

### 1.2 Open

`configJSON`:

```json
{
  "base_dir": "/data/user/0/app/files/kvn",
  "agent_dir": "/data/user/0/app/files/agents",
  "xray_dir": "/data/user/0/app/files/xray",
  "xray_download": true
}
```

- `base_dir` — обязательный абсолютный путь, приватная папка приложения. Внутри (хранилище версии 3): `admins/` — сети, которыми управляет приложение: `networks.json` (список и активная сеть) и по каталогу на сеть `admins/<id>/` (кластер админа: ключи, серверы, копия записей); `client/` — подключения: `accesses.json` (список и активное подключение) и по каталогу на подключение `client/<id>/` (состояние, ключ устройства и необязательный `routing.json` — настройки раздельного туннелирования этого подключения), `client/lists/<sha256>` — импортированные списки и последние удачные копии скачанных (списки по ссылке и пресеты), `client/apps.json` — выбор приложений для VPN (Android, одно на устройство) (раздел 5, «Раздельное туннелирование»); `cache/xray/<версия>/` (скачанные архивы xray для узлов), `storage.check`. Рядом с каталогом сети: после восстановления поверх повреждённых данных админа — `admins/<id>.damaged-<время>/` (`cluster.recover`); после отказа от роли админа и после «стать главным» — `admins/<id>.previous-<время>/` (`admin.leave`, `cluster.takeover`); пока идёт «стать главным» — `admins/<id>.takeover/` (новый кластер до того, как он займёт место каталога сети; прерванная операция продолжается в нём). Методы админа работают с активной сетью (раздел 5, «Сети»); перевода хранилища для нескольких сетей не нужно — тот же формат 3.
- `agent_dir` — каталог с `kvn-agent-linux-amd64` и `kvn-agent-linux-arm64` (или те же имена с `.gz`); нужен только для `server.add`.
- `xray_dir` — каталог с закреплёнными архивами xray для узлов (`Xray-linux-64.zip`, `Xray-linux-arm64-v8a.zip`), только чтение, как `KVN_XRAY_CACHE`; файл с неверным SHA-256 — ошибка.
- `xray_download` (по умолчанию `true`) — если архива нет ни в `xray_dir`, ни в кэше, скачать его с GitHub в `base_dir/cache` (с проверкой SHA-256 и событиями хода загрузки). `false` — только `xray_dir`.

`storageKey` — 32 байта. Платформа создаёт ключ один раз, хранит в Keychain (macOS) или Keystore (Android) и передаёт при каждом открытии. Ключом шифруются (XChaCha20-Poly1305, `internal/secret`, новый случайный nonce на каждую запись, атомарная замена файла) приватные ключи — ключ админа, SSH-ключ кластера, ключ восстановления, ключи ожидающего вступления (`admin/join.key` и собственный SSH-ключ `admin/join_ssh`), ключ устройства — и файлы данных: в каталоге сети `records.json`, `servers.json`, `config.json`, `recovery.json`, `pairings.json` (приглашения админа с секретами сопряжения), `join.json` (ожидающее вступление со ссылкой-приглашением); в каталоге подключения `state.json` (в записях и состоянии — учётные данные VLESS); списки `admins/networks.json` и `client/accesses.json` (секретов в них нет, только ID и время, но шифруются так же). Версия формата и имя файла аутентифицируются, так что файлы разного вида нельзя подменить друг другом (файлы одного вида разных подключений или сетей — можно, как и откатить файл к старой копии с этого же устройства, `docs/M2.md`, п. 5.1). Открытыми остаются только открытые ключи `cluster_ssh.pub` и `join_ssh.pub` и кэш архивов xray. Чужой ключ обнаруживается сразу при открытии по файлу `storage.check`; в нём же — версия хранилища.

Хранилище версии 2 (до issue #17: одно подключение в `client/`, один кластер админа в `admin/`) `Open` переводит в версию 3 сам: сначала пишет списки (`client/accesses.json`, `admins/networks.json`) с новыми ID, затем переименовывает файлы подключения в `client/<id>/`, а каталог `admin/` (и `admin.takeover/`, если «стать главным» прервалось между переименованиями) — в `admins/<id>/` (`admins/<id>.takeover/`). Ни один байт не переписывается: ключ устройства, ключ админа, SSH-ключ кластера и записи остаются теми же. Каталоги сбрасываются на диск, и только потом `storage.check` получает версию 3. Прерванный перевод следующий `Open` доделывает; в любой момент каждый файл лежит ровно в одном месте. Отложенные раньше `admin.previous-*` и `admin.damaged-*` остаются на месте. Хранилище версии 1 (до issue #6: ключи зашифрованы, файлы данных открыты) `Open` переводит в версию 2 сам (и затем в 3): каждый файл данных шифруется на месте (атомарная замена, чтение назад), каталоги сбрасываются на диск, и только потом `storage.check` получает версию 2. Если процесс прервался посередине, следующий `Open` доделывает работу — ничего не теряется. С версии 2 открытый файл данных не принимается (`storage_corrupt`): подложенному в открытом виде файлу (например, состоянию устройства с чужим корневым ключом) ядро не верит. Хранилище более новой версии, чем знает ядро, не открывается (`storage`). Откат приложения на версию до шифрования файлов данных не поддерживается: такое приложение видит хранилище версии 2 как `wrong_storage_key` и ничего в нём не меняет; приложение с хранилищем версии 2 не открывает версию 3 (`storage`, «newer version») и тоже ничего не меняет.

Ошибка `Open` — текст ошибки равен JSON ошибки из раздела 2: `{"code":"wrong_storage_key","message":"..."}`. Коды: `bad_request` (конфиг, длина ключа), `wrong_storage_key`, `storage` (каталог недоступен, перевод хранилища не удался — повторите, хранилище новее приложения).

### 1.3 Потоки

- `Call` блокирует поток до конца метода; вызывайте его не из UI-потока. Вызовы из разных потоков одновременно допустимы.
- Долгие методы (`server.add`, `server.upgrade`, `cluster.recover`, `cluster.takeover`, `xray.prepare`, `admin.join_wait`, `routing.update`) не блокируют: `Call` сразу возвращает `operation_id` (раздел 3).
- Изменения локального состояния админа выполняются по одному (у каждой сети своя блокировка); долгие операции берут эту блокировку только на короткие локальные шаги, поэтому остальные вызовы во время установки сервера работают.
- Вызов метода админа привязан к сети, активной в момент вызова (раздел 5, «Сети»): `cluster.use` во время вызова не переносит его на другую сеть. Долгая операция над сетью (`server.add`, `server.upgrade`, `cluster.recover`, `cluster.takeover`, `admin.join_wait`) до конца работает с той сетью, на которой началась; её события несут `network` и `cluster_id` (раздел 4).
- События приходят по порядку из одной горутины (не главный поток). В обработчике события нельзя вызывать `Close`; вызывать `Call` можно.

### 1.4 Что не сохраняется и не попадает наружу

- Пароль SSH (`password`), ключ входа (`identity_pem`) и его парольная фраза (`identity_passphrase`) используются только для входа: не пишутся на диск, в события, журналы, ответы и тексты ошибок (`TestPasswordNeverLeaks`, `TestIdentityPassphrase`); после установки сервер входит ключом кластера, ключ входа в приложении не хранится. Ошибки разбора запроса не повторяют значения полей.
- Ядро не журналирует адреса назначения; журнал движка по умолчанию выключен, адреса в нём маскируются.
- Ссылки второго устройства админа — приглашение `kvn://a/` (в нём секрет сопряжения) и запрос `kvn://r/` — бывают только в ответах методов (`admin.pair`, `admin.join`, `cluster.state`), не в журналах, событиях и текстах ошибок.
- Ограничение: строки Go неизменяемы, поэтому пароль и парольная фраза остаются в памяти процесса до сборки мусора (копия фразы, по которой расшифровывается ключ, обнуляется сразу).

## 2. Ответ и ошибки

`Call` всегда возвращает JSON-объект ровно с одним из полей `result` и `error`; необязательный `log` — строки хода и предупреждений синхронного вызова (например, `"delivered to 1 of 2 servers"`, `"  vps2: not reached; it gets the change from the other servers"`, `"warning: vps1: ..."`):

```json
{"result": {"id": "c-1a2b3c4d5e6f", "name": "alice", "status": "active"}, "log": ["delivered to 1 of 1 servers"]}
{"error": {"code": "device_limit", "message": "client has reached its device limit (or its policy is missing)"}}
```

`code` — стабильный машинный код (для локализации в UI), `message` — пояснение на английском (как в CLI). Ошибка `limit_exceeded` несёт ещё `limit` — какой предел превышен, чтобы экрану не разбирать текст: `{"code": "limit_exceeded", "message": "...", "limit": {"what": "domains", "value": 120000, "max": 100000}}`; `what` — `domains`, `cidrs`, `keywords`, `regexps` (пределы формата), `rules` (записи «Моих сайтов»), `lists` (списки подключения), `file_bytes` (файл или скачанный список), `gzip_ratio` (сжатие скачанного), `packages` (выбранные приложения). Запрос — JSON-объект; пустая строка равна `{}`; неизвестные поля и данные после объекта — `bad_request`.

Ответ метода, привязанного к управляемой сети (методы админа, раздел 5, «Сети»), и ответ на запуск долгой операции над сетью несут ещё `network` — ID сети в списке (`n-…`) — и `cluster_id`, если он уже известен (у вступающей сети — из приглашения; у создаваемой или восстанавливаемой в новое место его ещё нет): `{"result": {...}, "network": "n-1a2b3c4d5e6f", "cluster_id": "088fac5a9ab987f7"}`, `{"error": {"code": "admin_key_refused", ...}, "network": "n-…", "cluster_id": "…"}`. По ним приложение относит ответ и ошибку (например, `admin_key_refused`) к своей сети, даже если активная сеть сменилась, пока вызов шёл.

| Код | Когда |
|---|---|
| `bad_request` | неверный JSON, неизвестное или неверное поле, недопустимое значение |
| `unknown_method` | нет такого метода |
| `not_found` | нет клиента, устройства, сервера, операции, подключения (`profile.use`, `profile.remove`, `profile.refresh` с `id`) или управляемой сети (`cluster.use`, `admin.join_wait` и `admin.join_cancel` с `id`); операция уже завершена (`operation.cancel`) |
| `ambiguous` | имя клиента или устройства не однозначно — передайте ID |
| `busy` | та же операция (тот же сервер; восстановление; загрузка xray; ожидание вступления той же сети) уже идёт; `cluster.use`, `cluster.create`, `admin.join`, `admin.leave`, запуск `cluster.recover` и `cluster.takeover` — пока над какой-либо сетью идёт `server.add`, `server.upgrade`, `cluster.recover` или `cluster.takeover` (раздел 5, «Сети») |
| `cancelled` | операция отменена |
| `timeout` | истекло время ожидания |
| `closed` | ядро закрыто |
| `failed` | прочая ошибка без отдельного кода; смысл — в `message` |
| `internal` | ошибка в ядре (паника обработчика) |
| `storage` | `base_dir` недоступен |
| `wrong_storage_key` | ключ хранилища не открывает данные приложения |
| `storage_corrupt` | файл данных приложения есть, но не читается: повреждён или изменён (не расшифровывается, открыт там, где должен быть зашифрован, не разбирается). Ядро не считает такие данные пустыми и ничего не перезаписывает. Данные админа (`cluster.*`, `server.*`, `client.*`, `device.*`, …) — выход через `cluster.recover`, который откладывает повреждённый каталог в сторону; данные подключения (`profile.state`, `profile.refresh`, `vpn.config`, `vpn.start` с профилем устройства, …) — новое приглашение (`profile.accept`; админ выдаёт его через `device.invite` с `reset`) или удаление этого подключения (`profile.remove`); повреждённый список подключений `profile.accept` собирает заново из каталогов подключений. В `message` — имя файла, без содержимого |
| `not_initialized` | у приложения ещё нет кластера (`cluster.create`) |
| `already_initialized` | это устройство уже управляет сетью из приглашения админа (`admin.join`); сеть уже готова (`admin.join_wait`). С issue #17 `cluster.create` и `cluster.recover` его не возвращают: они добавляют сеть |
| `client_revoked` | клиент отозван навсегда |
| `device_limit` | у клиента предел устройств (или нет его политики) |
| `no_servers` | нет серверов с VLESS — приглашение не выдать |
| `server_unreachable` | нужный сервер или все серверы недоступны |
| `not_delivered` | изменение сохранено локально, но ни один сервер его не получил (уйдёт при следующем вызове) |
| `rejected` | сервер отклонил запись |
| `device_enrolled` | устройство уже зарегистрировалось — новое приглашение только с `reset` |
| `not_root` | нужен корневой ключ кластера |
| `already_revoked` | ключ админа уже отозван |
| `root_key_irrevocable` | корневой ключ нельзя отозвать (только восстановление) |
| `foreign_cluster` | на сервере агент другого кластера; сервер не изменён |
| `ssh_auth_failed` | сервер отверг вход по SSH (пароль, ключ, пользователь) |
| `no_sudo` | пользователь не может выполнять команды через sudo |
| `host_key_mismatch` | ключ хоста не совпал с закреплённым или с `host_key` |
| `identity_passphrase_needed` | ключ входа (`identity_pem`) зашифрован, а `identity_passphrase` нет |
| `identity_passphrase_wrong` | `identity_passphrase` не расшифровывает ключ входа |
| `identity_unsupported` | формат или шифрование ключа входа не поддерживаются (зашифрованный PKCS#8, шифр не `aes256-ctr`/`aes256-cbc`, EC с явными параметрами кривой); в `message` — что именно и как пересохранить ключ |
| `agent_binary_missing` | нет бинарника агента в `agent_dir` |
| `agent_too_old` | агент на сервере не умеет восстановление или перерегистрацию устройства (`device.invite` с `reset`) |
| `agent_newer` | на сервере агент новее, чем в этом приложении (`server.upgrade`, `server.add`): старый не ставится поверх нового — обновите приложение |
| `last_server` | изменение оставит клиентов без активного сервера (`server.set`, `server.remove`); повторите с `force` |
| `node_removed` | сервер удалён из кластера (`server.set`; `server.add` узла, удалённого как скомпрометированный) |
| `xray_unavailable` | архив xray не найден, не скачался или не прошёл проверку |
| `not_enrolled` | у приложения нет активного подключения (приглашений не принято или удалено последнее подключение) |
| `already_enrolled` | с issue #17 не возвращается (приглашение добавляет подключение); код оставлен для старых приложений |
| `invite_invalid` | ссылка не разбирается или узел её не знает |
| `invite_expired` | срок приглашения истёк |
| `invite_used` | приглашение уже использовано |
| `rate_limited` | узел ограничил число подписанных запросов этого устройства (неверные токены не ограничиваются) |
| `pairing_invalid` | ссылка второго устройства админа не разбирается; запрос не из приглашения этого приложения (чужая сеть, нет такого приглашения или оно отменено, код подлинности не совпал) |
| `pairing_expired` | срок приглашения админа истёк |
| `pairing_used` | приглашение админа уже использовано (одноразовое) |
| `already_admin` | ключ из запроса уже админ |
| `wrong_cluster` | сервер из приглашения админа уже в другой сети (переведён на новый корень): приглашение устарело |
| `clock_skew` | серверы не принимают запросы этого устройства: часы расходятся больше чем на 5 минут |
| `admin_key_refused` | все серверы, ответившие внутри VLESS, отвергли ключ админа этого приложения: его отозвали, сеть перешла на другой корень или часы устройства неверны (выход — `admin.leave`) |
| `no_ssh_key` | операции нужен вход на серверы по SSH, а у приложения нет SSH-ключа: второе устройство админа без входа на серверы («помощник») — `server.add`, `server.upgrade`, `cluster.takeover` |
| `not_admin` | `cluster.takeover` на устройстве, которое не второе устройство админа сети: кластера нет или у него уже корневой ключ |
| `node_refused` | узел отказал в подписанном запросе устройства (`unauthorized`, `wrong_node`) |
| `no_profile` | `vpn.start` в `kvntunnel` без профиля |
| `vpn_running` | VPN уже запущен; `profile.accept`, `profile.use` (другое подключение) и `profile.remove` активного подключения, пока VPN этого ядра работает (или запускается) с профилем подключения |
| `vpn_start_failed` | движок не запустился (порт занят, неверный дескриптор и т. п.) |
| `limit_exceeded` | превышен предел раздельного туннелирования (`docs/M5.md`, п. 6.3): записей «Моих сайтов» больше 1 000, списков больше 16, доменов во всех правилах больше 100 000, сетей больше 30 000, `keyword:` больше 256, `regexp:` больше 32, файл больше 8 МиБ, выбранных приложений больше 1 000 (`routing.apps_set`); у правил сети (`cluster.routing_set`) — списков больше 16 (`lists`), записей во всех списках больше 2 000 (`entries`), запись больше 64 КиБ (`bytes`), `keyword:` больше 256 (`keywords`), `regexp:` больше 32 (`regexps`); `limit` — какой предел, значение и предел (выше), в `message` — то же словами. Ничего не сохраняется: список не включается целиком, а не обрезается |
| `list_invalid` | список не разобрался ни в одном формате (больше половины строк, не считая комментариев, не разбирается) или в нём нет ни одной записи (`routing.parse`, `routing.set` с `text`) |
| `apps_empty` | `routing.apps_set` с режимом `only` без единого приложения (VPN не вёз бы ничего) |
| `url_refused` | ссылка списка не годится (`routing.set`, `cluster.routing_set`): не `https`, с именем пользователя, длиннее 512 байт, узел — IP-литерал частной, локальной или служебной сети, `localhost`, имя в `.invalid`, `.local`, `.localhost` или имя без точки. Как код неудачной загрузки списка (`update_error` в `routing.get`) — то же для ссылки и для перенаправления, а также больше 3 перенаправлений |
| `fetch_failed` | код неудачной загрузки списка (`update_error` в `routing.get`, итог `routing.update`): нет соединения с источником через туннель, ошибка TLS или сертификата, ответ не 200/304, тайм-аут (60 с на загрузку, 20 с без данных), повреждённое тело; в `message` — причина без ссылки |

## 3. Операции

Долгий метод возвращает `{"result": {"operation_id": "op-1a2b3c4d5e6f"}}` сразу после проверки запроса. Дальше — события `operation.started`, `operation.progress` (сколько угодно), затем одно из `operation.done` (с `result`) или `operation.failed` (с `error`). В запросе долгого метода можно передать свой `operation_id` (1–64 символа `A-Za-z0-9._-`): так UI знает ID до ответа — события операции могут прийти раньше, чем `Call` вернётся. Отмена — `operation.cancel`; операция завершится событием `operation.failed` с кодом `cancelled` (установка идемпотентна: прерванный `server.add` можно повторить). Последние 32 завершённые операции доступны через `operation.get`/`operation.list`. Операция над управляемой сетью (`server.add`, `server.upgrade`, `cluster.recover`, `cluster.takeover`, `admin.join_wait`) несёт `network` и `cluster_id` (раздел 2) в ответе на запуск, в каждом своём событии и в объекте операции: экран хода называет свою сеть, а события не смешиваются с экранами другой сети.

Объект операции:

```json
{"operation_id": "add-1", "method": "server.add", "state": "running|done|failed",
 "started_at": "2026-12-14T10:00:00Z", "finished_at": "2026-12-14T10:03:10Z",
 "result": {}, "error": {"code": "...", "message": "..."}}
```

## 4. События

Формат: `{"seq": 7, "type": "operation.progress", "time": "2026-12-14T10:00:00.123Z", "data": {...}}`. `seq` растёт на 1 с каждым событием ядра.

| Тип | `data` |
|---|---|
| `operation.started` | `{"operation_id", "method"}`; у операции над управляемой сетью в нём и в остальных событиях `operation.*` — ещё `network`, `cluster_id` (раздел 3) |
| `operation.progress` | `{"operation_id"}` и одно из: `"step": {"step", "title", "status", "message", "message_id", "message_args", "server"}` — шаг установки (`server` — имя сервера в операциях над несколькими серверами: `server.upgrade`, `cluster.recover`; в `server.add` его нет) (`status`: `running`, `done`, `skipped`, `warning`, `failed`, `progress`; `message_id` и `message_args` — ниже, «Сообщения шагов»); `"log": "..."` — строка хода или предупреждения (например, `trusting host key SHA256:... on first use`); `"download": {"asset", "done", "total"}` — загрузка архива xray в байтах (`total` = -1, если размер неизвестен); `"join": {"state", "node"}` — ход `admin.join_wait` при каждой смене (`state`: `waiting` — серверы отвечают, подтверждения ещё нет; `unreachable` — ни один сервер приглашения не отвечает; `granted` — сервер `node` (ID узла) принял ключ; `syncing` — записи берутся с него) |
| `operation.done` | `{"operation_id", "method", "result"}` |
| `record.overwritten` | `{"kind", "id", "name", "deleted", "by", "by_name"}` — заметка о перезаписи (`docs/ADMINS.md`, п. 6): синхронизация заменила запись, которую это приложение подписало за последние 10 минут, версией другого админа (`by` — ID его ключа, `by_name` — имя из `admin_info`, если есть; `deleted` — он её удалил). `kind` — `client`, `policy`, `device`, `node`, `cluster`; `name` — имя сущности, если известно. Приходит во время вызова, чья синхронизация это обнаружила, вместе со строкой `log` `warning: client alice was changed by admin "Mac" after your change`; экран сущности показывает тихую строку. Ещё `network`, `cluster_id` — сеть этого вызова: заметку показывают только на экранах этой сети |
| `operation.failed` | `{"operation_id", "method", "error": {"code", "message"}}` |
| `vpn.state` | `{"state": "stopped|starting|running|stopping|failed", "message"}` (`message` объясняет `failed`) |
| `vpn.link` | `{"state": "checking|up|down"}` — отвечает ли узел через работающий туннель (раздел 5, «Связь с узлом»); только при изменении |
| `vpn.server` | `{"id", "name", "pinned", "reason": "start|failover|user|profile", "from_id", "from_name", "since"}` — движок работает с этим сервером (раздел 5, «Выбор сервера и переключение»): при запуске, после переключения или изменения режима; `from_*` — сервер до переключения (только если это другой сервер) |
| `vpn.health` | `{"ok": true, "latency_ms"}` или `{"ok": false, "error"}` — периодическая проверка (`health_interval_sec`) |
| `vpn.stats` | `{"uplink", "downlink", "direct_uplink", "direct_downlink"}` — байты с запуска, раз в `stats_interval_sec` |
| `cluster.list_changed` | `{"active": "n-…", "ids": ["n-…", ...]}` — изменились список управляемых сетей, активная сеть или то, что список говорит о сети (`cluster.use`, `cluster.create`, `cluster.rename`, `admin.join`, `admin.join_cancel`, `admin.leave`; конец `admin.join_wait`, `cluster.recover`, `cluster.takeover`, `server.add`). `active` — пусто, если сетей нет. Приложение перечитывает `cluster.list` |
| `profile.changed` | `{"id": "a-…", "state": <состояние профиля, как в profile.state>}` — изменилось **активное** подключение: после `profile.accept`, `profile.refresh` активного, проверки связи, `profile.use`, `profile.remove` активного. `id` — активное подключение; без `state` — активного подключения нет (удалено последнее; тогда и `id` пуст) или его состояние не читается. Обновление неактивного подключения (`profile.refresh` с `id`) этого события не даёт: платформы по `profile.changed` без доступа выключают VPN |
| `profile.list_changed` | `{"active": "a-…", "ids": ["a-…", ...]}` — изменились список подключений или активное подключение (`profile.accept`, `profile.use`, `profile.remove`) |
| `routing.changed` | `{"id": "a-…"}` — изменились настройки раздельного туннелирования подключения (`routing.set`); `{"id": "a-…", "source": "network"}` — пришли изменившиеся правила сети (с профилем: `profile.refresh`, проверка связи; движок уже получил новый профиль, как при `routing.set`, без `vpn.state` и `vpn.server`). Приложение перечитывает `routing.get`; на macOS приложение передаёт расширению новый профиль (`vpn.config` → `vpn.update`), если VPN включён с этим подключением |
| `routing.updating` | `{"id": "a-…", "lists": ["ru-blocked", ...]}` — начинается загрузка списков подключения через туннель (по расписанию, после `routing.set` с новым списком, `routing.update`); у этих списков в `routing.get` — `loading`. Ссылок в событии нет |
| `routing.updated` | `{"id": "a-…", "lists": [{"id", "updated", "error"}]}` — загрузка закончилась: `updated` — содержимое списка изменилось, `error` — почему не удалось (`{"code", "message", "limit", "at"}`, коды — как у `update_error` в `routing.get`; прежняя копия остаётся в силе). Приложение перечитывает `routing.get`. Если содержимое изменилось и VPN ядра работает с этим подключением, ядро уже перезапустило движок с новыми правилами в том же TUN (как при `routing.set`); на macOS приложение передаёт расширению новый профиль (`vpn.config` → `vpn.update`) |
| `routing.apps_changed` | `{"mode": "all|exclude|only"}` — изменился выбор приложений (`routing.apps_set`; Android). Пакетов в событии нет. Служба VPN Android, если VPN включён, перечитывает `routing.apps_get` и, если применённые списки изменились, создаёт новый TUN и передаёт его ядру (`vpn.update` с `tun_fd`) |
| `error` | `{"message"}` — событие не удалось закодировать (ошибка ядра) |

Шаги `server.add` (`step`): `connect`, `root-access`, `os`, `existing`, `packages`, `auto-upgrades`, `bbr`, `ssh-key`, `ssh-harden`, `firewall`, `fail2ban`, `xray`, `agent`, `units`, `init`, `start`, `records`, `self-check`. Шаги `cluster.recover`: `connect`, `root-access`, `ssh-key` — для каждого сервера по очереди (вход на все до любых изменений), затем `reroot` для каждого. Шаги `server.upgrade` — для каждого сервера по очереди: `connect`, `os`, `existing`, `xray`, `agent`, `units`, `start`, `records`, `self-check`, `peers` (ожидание синхронизации с соседями).

**Сообщения шагов.** `title` и `message` — английский текст для CLI и журналов. Для перевода в интерфейсе шаг узнаётся по `step`, а сообщение — по `message_id` (если есть) с подстановкой значений из `message_args` (объект строк; объём — в байтах). Нет `message_id` — у сообщения нет постоянного вида (неожиданная ошибка, вывод команды на сервере): показывается `message` как есть. Незнакомые `step` и `message_id` (ядро новее приложения) показываются так же — `title` и `message`. Тест `TestCoreAPIDoc` проверяет, что каждый ID из исходников есть в этой таблице, а тест приложения `step_messages_test` — что у каждого ID из таблицы есть перевод.

| `message_id` | Статус | `message_args` | Смысл |
|---|---|---|---|
| `connect.root` | `done` | `address` | вход под root |
| `connect.cluster_key` | `done` | `address` | вход под root ключом кластера (сервер уже настраивался) |
| `connect.user` | `done` | `address`, `user` | вход под пользователем с sudo |
| `connect.no_password` | `failed` | `user` | ключ кластера не подходит, а пароля нет |
| `connect.rejected` | `failed` | `user` | сервер не принял имя пользователя и пароль или ключ |
| `connect.root_key_rejected` | `failed` | — | для root не подошёл ни ключ кластера, ни данный ключ |
| `connect.root_password_rejected` | `failed` | — | вход root по паролю закрыт или у root нет пароля: нужен пользователь с sudo |
| `root_access.not_needed` | `skipped` | — | уже root |
| `root_access.done` | `done` | — | ключ кластера разрешён для root, дальше — под root |
| `root_access.enabled` | `done` | `file` | то же, и вход root по ключу включён в `file` |
| `root_access.root_login_failed` | `failed` | — | root не входит по ключу кластера (sshd не пускает root) |
| `root_access.root_login_failed_reverted` | `failed` | — | то же, изменение sshd отменено |
| `root_access.no_sudo` | `failed` | — | на сервере нет sudo |
| `root_access.sudo_password_needed` | `failed` | `user` | sudo просит пароль, а его нет |
| `root_access.sudo_password_wrong` | `failed` | `user` | sudo не принял пароль |
| `root_access.sudo_denied` | `failed` | `user`, `detail` | пользователю нельзя выполнять команды от root |
| `root_access.sudo_not_root` | `failed` | — | sudo не дал прав root |
| `root_access.permit_failed` | `failed` | `before` | не удалось разрешить вход root по ключу, изменение отменено |
| `os.done` | `done` | `os`, `arch` | система и архитектура |
| `os.unsupported` | `failed` | `os`, `version` | система не поддерживается (нужны Debian 12+ или Ubuntu 22.04+) |
| `os.unsupported_arch` | `failed` | `arch` | архитектура не поддерживается |
| `os.not_root` | `failed` | — | команды выполняются не от root |
| `os.port_in_use` | `failed` | `port`, `detail` | порт VPN занят другой программой |
| `existing.fresh` | `skipped` | — | установки нет |
| `existing.found` | `done` | `node` | найдена установка этого кластера, её состояние сохраняется |
| `existing.foreign_cluster` | `failed` | `found`, `expected` | сервер принадлежит другому кластеру |
| `existing.missing` | `failed` | — | на сервере нет kvn (обновлять нечего; нужен `server.add`) |
| `existing.wrong_node` | `failed` | `node`, `expected` | на сервере другой узел, чем в записи |
| `packages.done` | `done` | — | система обновлена, пакеты установлены |
| `packages.no_upgrade` | `done` | — | пакеты установлены без обновления системы |
| `auto_upgrades.not_started` | `warning` | `error` | служба автообновлений не запустилась |
| `bbr.done` | `done` | — | BBR включён |
| `bbr.inactive` | `warning` | `file`, `now` | BBR не включился (ожидаемо в контейнерах) |
| `ssh_key.done` | `done` | — | вход по ключу проверен |
| `ssh_key.login_failed` | `failed` | — | вход по ключу кластера не работает |
| `ssh_harden.done` | `done` | — | вход по паролю выключен, вход по ключу проверен |
| `ssh_harden.key_login_failed` | `failed` | — | вход по ключу не работает, пароли не выключаются |
| `ssh_harden.reverted` | `failed` | — | настройка SSH отменена из-за ошибки |
| `firewall.done` | `done` | `ports` | открыты порты TCP |
| `firewall.done_ufw` | `done` | `ports` | то же, и порт открыт в ufw |
| `firewall.done_ufw_failed` | `done` | `ports`, `error` | то же, но ufw не открыл порт |
| `firewall.no_nftables` | `warning` | `error` | nftables нет, брандмауэр не включён |
| `firewall.load_failed` | `warning` | `error` | правила nftables не загрузились |
| `firewall.not_enabled` | `warning` | `unit`, `error` | правила загружены, но служба не включена |
| `firewall.rolled_back` | `failed` | — | с брандмауэром не открываются новые SSH-соединения, он отменён |
| `fail2ban.done` | `done` | — | защита SSH работает |
| `fail2ban.not_started` | `warning` | `error` | fail2ban не запустился |
| `fail2ban.jail_inactive` | `warning` | `error` | защита SSH в fail2ban не включилась |
| `xray.installed` | `skipped` | `version` | нужная сборка xray уже стоит |
| `xray.obtain` | `progress` | — | архив xray готовится на этом устройстве (из сборки приложения, кэша или загрузки) |
| `xray.uploading` | `progress` | `bytes` | xray загружается на сервер |
| `xray.done` | `done` | `bytes`, `version` | xray загружен и проверен на сервере |
| `xray.no_build` | `failed` | `arch` | нет сборки xray для архитектуры |
| `xray.unavailable` | `failed` | `version`, `arch` | архив xray не получен на этом устройстве |
| `xray.checksum` | `failed` | `version`, `arch` | контрольная сумма xray не совпала, на сервер не загружен |
| `agent.up_to_date` | `skipped` | — | агент уже этой версии |
| `agent.done` | `done` | `sha256` | агент установлен (начало контрольной суммы) |
| `agent.checksum` | `failed` | — | контрольная сумма загруженного агента не совпала |
| `agent.newer` | `failed` | `installed`, `new` | на сервере агент новее устанавливаемого; не заменён |
| `units.unchanged` | `done` | — | службы не изменились |
| `init.done` | `done` | `node` | ключи узла созданы |
| `init.foreign_cluster` | `failed` | — | агент принадлежит другому кластеру |
| `records.done` | `done` | `sent`, `new` | записи кластера переданы |
| `records.unreachable` | `failed` | — | агент не отвечает |
| `records.wrong_node` | `failed` | `node`, `expected` | отвечает не тот узел |
| `records.rejected` | `failed` | — | агент отклонил записи |
| `self_check.done` | `done` | `agent`, `xray`, `port` | агент и xray работают, порт слушается |
| `self_check.done_tls` | `done` | `agent`, `xray`, `port` | то же, и маскировка TLS отвечает |
| `self_check.tls_failed` | `warning` | `agent`, `xray`, `port`, `address`, `error` | проверка TLS с этого устройства не прошла (может быть из-за сети устройства) |
| `self_check.unhealthy` | `failed` | `error` | xray не работает |
| `self_check.not_listening` | `failed` | `port` | порт VPN никто не слушает |
| `reroot.already_done` | `skipped` | — | сделано прерванным запуском раньше |
| `reroot.resigned` | `progress` | `count` | записи переподписаны новым корневым ключом |
| `reroot.done` | `done` | `node`, `from`, `to`, `backup` | узел перешёл в новый кластер, старая база сохранена |
| `peers.in_sync` | `done` | `count` | обмен с соседями после обновления прошёл, записи совпали |
| `peers.none` | `skipped` | — | ждать некого (соседей нет или они не обмениваются) |
| `peers.waiting` | `progress` | `pending` | ждём соседей (имена через запятую) |
| `peers.timeout` | `failed` | `pending` | соседи не синхронизировались за 2 минуты |
| `peers.unhealthy` | `failed` | `error` | агент после обновления не отвечает или xray не работает |

## 5. Методы

Ниже «→» — `result`. Поля времени — RFC 3339 (UTC). Объём — в байтах.

### Общие

### `core.version`

`{}` → `{"version": "0.1.0-dev", "xray_core": "26.11.9", "xray_node": "26.11.9", "api": 1, "surface": "full"}`. В `kvntunnel`: `surface` = `tunnel`, без `xray_node`. `api` растёт при несовместимых изменениях интерфейса.

### `core.methods`

`{}` → `{"methods": ["admin.list", ...]}` — методы этой поверхности.

### `operation.get`

`{"operation_id": "add-1"}` → объект операции (раздел 3). Ошибки: `not_found`.

### `operation.list`

`{}` → `{"operations": [<объект операции>, ...]}` — идущие и последние завершённые.

### `operation.cancel`

`{"operation_id": "add-1"}` → `{"operation_id": "add-1", "cancelling": true}`. Отмена асинхронна: дождитесь `operation.failed` с `cancelled`. Ошибки: `not_found` (нет такой или уже завершена).

### Сети

**Несколько управляемых сетей** (issue #17, часть 3). Приложение может управлять несколькими отдельными сетями: у каждой свой каталог `admins/<id>/` (ключ админа, SSH-ключ, серверы, копия записей) и своя роль — главное устройство, совладелец или помощник. ID сети в списке — `n-` и 12 шестнадцатеричных цифр, он не меняется, пока сеть в списке (в том числе после «стать главным», когда у сети новый `cluster_id`). Одна сеть **активная**: к ней относятся все методы админа (`cluster.state`, `cluster.rename`, `cluster.routing_get`, `cluster.routing_set`, `server.*`, `client.*`, `device.*`, `usage.*`, `admin.*`, `cluster.takeover`) с прежними запросами и ответами. Переключить — `cluster.use`; список — `cluster.list`. `cluster.create`, `admin.join` и `cluster.recover` **добавляют** сеть рядом с остальными (вместо `already_initialized`); новая сеть становится активной, как только создана (`cluster.create`, `admin.join`; `cluster.recover` — в конце операции). `admin.leave` убирает активную сеть из списка (каталог откладывается, как раньше), активной становится первая из оставшихся. Пока сетей нет, `cluster.state` отвечает `{"initialized": false}`, остальные методы админа — `not_initialized`, как в приложении без кластера.

Незаконченная сеть — тоже элемент списка: созданная, но без серверов и людей (`setup_unfinished`: продолжить — `server.add`; бросить — `admin.leave` с `force`), ожидающая вступления (`state: joining`: продолжить — `admin.join_wait`; бросить — `admin.join_cancel`), восстановление, прерванное до конца (`state: recovering`: продолжить — `cluster.recover` на этой сети; бросить — `admin.leave` с `force`, каталог откладывается), «стать главным», прерванное между переименованиями (`state: takeover`: закончить — `cluster.takeover` на этой сети).

**Привязка и `busy`.** Каждый вызов работает с сетью, активной в момент вызова; долгая операция — до конца с той сетью, где началась (раздел 1.3); ответы и события несут `network` и `cluster_id`. Правило: пока над какой-либо сетью идёт `server.add`, `server.upgrade`, `cluster.recover` или `cluster.takeover`, методы, меняющие список или активную сеть, — `cluster.use`, `cluster.create`, `admin.join`, `admin.leave` — и запуск `cluster.recover` и `cluster.takeover` отвечают `busy`; остальные методы работают. `admin.join_wait` правило не задевает: ожидание вступления идёт в фоне для своей сети (оно пишет только в её каталог), а пользователь тем временем может переключаться, создавать и вступать в другие сети; `admin.join_cancel` тоже работает всегда.

CLI не меняется: у него одна сеть на каталог (`--home`).

### `cluster.list`

`{}` → `{"networks": [...], "active": "n-…"}` — управляемые сети в порядке добавления, без сети (по локальным данным). `active` — пусто, если сетей нет. Элемент:

```json
{"id": "n-1a2b3c4d5e6f", "active": true, "added_at": "...", "state": "ready",
 "cluster_id": "088fac5a9ab987f7", "name": "fam", "role": "main",
 "servers": 1, "clients": 3, "devices": 5, "ssh": true,
 "setup_unfinished": false, "takeover": false,
 "recovery": {"old_cluster_id": "...", "unrecovered": ["vps3"]},
 "join": {"cluster_id": "...", "cluster_name": "...", "request": "kvn://r/...", "fingerprint": "..."},
 "old_cluster_id": "...", "error": {"code": "storage_corrupt", "message": "..."}}
```

`state`: `ready` — сеть, которой приложение управляет; `joining` — ждёт выдачи доступа (`join` — как в `cluster.state`; `cluster_id` и `name` — из приглашения); `recovering` — восстановление в эту сеть не закончено (`old_cluster_id` — сеть, с которой переводятся серверы); `takeover` — «стать главным» остановилось между переименованиями (`cluster_id` и `name` — нового кластера); `damaged` — файл сети не читается (`error`; выход — `cluster.recover` на этой сети). `role` (у `ready`): `main` — главное устройство (корневой ключ), `co_owner` — совладелец (второе устройство с входом на серверы), `helper` — помощник. `servers`, `clients`, `devices`, `ssh`, `recovery` — как в `cluster.state`. `setup_unfinished` — сеть сделана здесь (корень), а в ней нет ни сервера, ни человека, ни устройства и нет восстановления (issue #16: приложение не показывает для неё вкладки админа и предлагает «Продолжить настройку»). `takeover` — «стать главным» не закончено (повторить `cluster.takeover` на этой сети). Ошибки нет: повреждённый список собирается заново из каталогов сетей.

### `cluster.use`

`{"id": "n-…"}` → как `cluster.list`. Делает сеть активной: методы админа дальше работают с ней. Событие `cluster.list_changed` (уже активная — без события). Ошибки: `bad_request` (нет `id`), `not_found`, `busy` (раздел «Сети»).

### Кластер

### `cluster.create`

`{"name": "fam"}` → состояние кластера:

```json
{"initialized": true, "name": "fam", "id": "088fac5a9ab987f7", "admin_key": "088fac5a9ab987f7",
 "root": true, "servers": 0, "clients": 0, "devices": 0, "ssh": true}
```

`root` — ключ этого приложения корневой (может выдавать и отзывать ключи админов). `servers` — серверы приложения и остальные живые узлы из записей (приложение второго админа ходит к узлам только внутри VLESS: серверов «своих» у него нет, а узлы есть). `ssh` — у приложения есть SSH-ключ для входа на серверы: у главного устройства — ключ кластера, у совладельца (второе устройство админа с входом на серверы) — свой; нет — у помощника: `server.add`, `server.upgrade`, удаление kvn с сервера и `cluster.takeover` ему недоступны (`no_ssh_key`). Создаёт новую сеть рядом с остальными (в свободном месте списка) и делает её активной; событие `cluster.list_changed`, в ответе — `network`. Ошибки: `bad_request` (пустое имя), `busy` (раздел «Сети»).

### `cluster.state`

`{}` → состояние кластера (как у `cluster.create`) по локальным данным, без сети; без кластера — `{"initialized": false, ...}`. Открывать кластер отдельно не нужно: он открывается вместе с ядром (`Open`).

Пока приложение вступает в сеть вторым админом (`admin.join`, кластера ещё нет), есть `join` — то же, что ответ `admin.join`: `{"cluster_id", "cluster_name", "name", "platform", "request", "key_id", "fingerprint", "expires_at", "ssh"}` (`ssh` — запрос просит вход на серверы); по нему экран после перезапуска снова показывает запрос и отпечаток и запускает `admin.join_wait`.

В приложении, которое само восстановило кластер (`cluster.recover`), есть ещё `recovery`: `{"old_cluster_id": "...", "unrecovered": ["vps3"]}` — ID покинутого кластера и имена узлов из записей, на которые приложение не входит (не переведены на новый корень или потеряны; пока не удалены `server.remove`). Пока `recovery` есть, `cluster.recover` в этом приложении переводит серверы того же старого кластера на тот же корень; в остальных приложениях поля нет.

### `cluster.rename`

`{"name": "Дача"}` → состояние кластера (как `cluster.state`). Новое имя сети: новая версия записи настроек кластера (`cluster`), подписанная ключом этого приложения. Её может подписать любой админ сети — главное устройство, совладелец или помощник: правила доверия не различают админов (`docs/ADMINS.md`, п. 2.1), так же как для остальных настроек кластера; UUID пользователя регистрации в записи сохраняется. Имя — 1–32 байта UTF-8 без управляющих и форматирующих символов и без пробелов по краям (как в `admin.rename`). Запись доставляется на серверы (`log` — доставка), `config.json` приложения тоже получает новое имя. Приложения сети видят имя со следующим обновлением профиля (`profile.refresh`, проверка связи): запись `cluster` приходит в каждом профиле, и `cluster_name` состояния профиля и имя профиля движка (`vpn.config`, уведомление Android) берутся из неё; другие админы — после своей синхронизации. Ошибки: `bad_request`, `not_initialized`, `busy` (идёт восстановление), `not_delivered`, `rejected`.

### `cluster.routing_get`

`{}` → правила сети (`docs/M5.md`, п. 4) после синхронизации с серверами:

```json
{"routing": {"mode": "except", "updated_at": "2026-12-19T08:00:00Z", "author": "<ID ключа>",
             "lists": [{"id": "sites-direct", "name": "Сайты напрямую", "action": "direct", "source": "inline",
                        "entries": ["bank.example.ru", "пример.рф", "2.56.40.0/24"], "domains": 2, "cidrs": 1},
                       {"id": "url-1", "name": "lists.example.org", "action": "proxy", "source": "url",
                        "url": "https://lists.example.org/blocked.txt", "domains": 0, "cidrs": 0},
                       {"id": "ru-blocked", "action": "proxy", "source": "preset", "preset": "ru-blocked", "domains": 0, "cidrs": 0}]},
 "unreadable": false,
 "servers": [{"name": "vps1", "node_id": "…", "routing": true}, {"name": "vps2", "node_id": "…", "routing": false}],
 "presets": [{"id": "ru-blocked", "action": "proxy", "heavy": false, ...}],
 "limits": {"lists": 16, "entries": 2000, "bytes": 65536}}
```

`routing` — `null`, если сеть правил не задаёт. Запись одна на сеть (вид `routing`, ID — ID кластера), подписывает любой админ сети, как остальные настройки. `mode` — режим для устройств с «Как задано в сети» (`""` — не задан: такие устройства идут «всё через VPN»); списки — в порядке записи (на устройстве списки по ссылке и записи действуют в этом порядке, пресеты — после них в порядке каталога); `entries` — записи списка `inline` так, как их пишет человек (`cluster.routing_set` читает их обратно). `unreadable` — у сети есть правила, которые эта версия не читает (записаны более новой версией); `cluster.routing_set` заменяет их. `servers` — отдаёт ли каждый сервер правила устройствам: `true` — агент с `routing` в `features`, `false` — агент до M5.4 (хранит и пересылает запись, но устройствам не отдаёт: «обновите сервер»), `null` — неизвестно (сервер недоступен, и у доступных нет его отчёта). `presets` — каталог (как в `routing.presets`), `limits` — пределы записи. Ошибки: `not_initialized`, `busy`, `server_unreachable`, `admin_key_refused`.

### `cluster.routing_set`

`{"mode": "except", "lists": [{"id", "name", "action", "preset" | "url" (+ "format") | "entries": [...] | "text" (+ "format")}], "clear": false}` → как `cluster.routing_get` и `"delivery": {"delivered": 2, "servers": 3}`. Синхронизируется, меняет правила, подписывает новую версию записи ключом этого приложения и доставляет на серверы (`log` — как у других изменений: `delivered to N of M servers` и недоставленные). Отсутствующие поля не меняются; `mode` `""` убирает режим; `lists` заменяет все списки. У списка ровно один источник: `preset` — ID из каталога этой версии (`action` — действие пресета, можно не передавать; `id` по умолчанию — ID пресета; пресет, которого нет в каталоге, но который уже есть в правилах, остаётся как есть); `url` — список, который устройства качают через туннель (`format` — как в `routing.parse`, правила ссылки — как в `routing.set`); `entries` — записи, как их вводит человек (как «Мои сайты»: имена, `full:`, `keyword:`, `regexp:`, международные имена, адреса и сети; имена и сети особого назначения — `.local`, `.lan`, `.invalid`, `example.com`, частные и документационные сети и т. п. — не принимаются: устройства их всё равно не применяют); `text` — содержимое файла (как в `routing.set`), записи которого кладутся в правила. Только `{"id"}` — оставить список с этим ID как есть. `action` — `proxy` или `direct` (`block` формат принимает, интерфейс не предлагает). `id` по умолчанию — `url-N` или `list-N`; у списка по ссылке без `name` имя — узел ссылки. Нет ни режима, ни списков — правила удаляются (надгробие записи; `"clear": true` — то же, без `mode` и `lists`): устройства возвращаются к своим настройкам, «Как задано в сети» — к «всё через VPN». Те же правила ещё раз ничего не подписывают. Проверки — как у узла (`model.Routing.Validate`): режим, ID, имена, действия, один источник, синтаксис записей и ссылок, не больше 16 списков, 2 000 записей и 64 КиБ, «напрямую» для `0.0.0.0/0`, `::/0` и префиксов короче `/8` (IPv4) и `/16` (IPv6) не принимается. Ошибки: `bad_request`, `url_refused`, `limit_exceeded` (с `limit`), `list_invalid` (`text`), `not_initialized`, `busy`, `not_delivered` (сохранено у себя, уйдёт со следующей командой), `rejected`, `server_unreachable`, `admin_key_refused`.

### `cluster.recover`

Долгая операция (раздел 3). Восстановление доступа через root (`ARCHITECTURE.md` п. 5.5, `M3.md` п. 7.6): переводит серверы на новый корневой ключ, созданный в этом приложении; устройства продолжают работать, старые ключи админов теряют власть над серверами.

```json
{"operation_id": "rec-1", "host": "203.0.113.5", "port": 22, "user": "root",
 "password": "...", "identity_pem": "-----BEGIN OPENSSH PRIVATE KEY-----...", "identity_passphrase": "...", "host_key": "SHA256:...",
 "name": "vps1", "keep_old_ssh_keys": false,
 "hosts": [{"host": "198.51.100.7", "port": 22, "user": "root", "password": "...", "identity_pem": "", "identity_passphrase": "", "host_key": "", "name": ""}]}
```

Куда: в активную сеть, если её место свободно (сетей нет), если восстановление в неё не закончено (`state: recovering`), если она сама восстановлена раньше и может принять ещё серверы того же старого кластера (`recovery`), или если её данные не читаются; иначе — в новую сеть рядом с остальными. `"add": true` — всегда в новую сеть (восстановить другую сеть, когда активная могла бы продолжить своё восстановление). Новая сеть становится активной в конце операции (и после неудачи, если в ней уже лежат новые ключи: тогда это незаконченное восстановление в списке — повторить `cluster.recover` на ней или бросить `admin.leave` с `force`); `cluster.list_changed`; события операции несут `network`. Если данные активной сети повреждены (`storage_corrupt`), перед входом на серверы её каталог `admins/<id>/` переименовывается в `admins/<id>.damaged-<время UTC>` (ничего не удаляется, файлы остаются зашифрованными), в `log` операции — строка об этом, и восстановление идёт в том же месте списка как в пустом. Серверы — `host` (с полями входа рядом) и/или `hosts` (у каждого свои поля входа); хотя бы один. `port` — 22, `user` — `root` (или пользователь с sudo); пароль или ключ (`identity_pem`, с `identity_passphrase`, если ключ зашифрован; форматы — у `server.add`) — как удобнее; у каждого сервера из `hosts` свои поля входа, в том числе фраза; `host_key` — ожидаемый отпечаток (без него — доверие при первом подключении, отпечаток приходит в `log`). Сначала вход на все серверы (если хоть один не удался — ничего не меняется, новый ключ SSH снимается с тех, куда уже вошли), затем записи всех сливаются, переподписываются один раз и все серверы переводятся одним набором. В пустом приложении создаётся новый кластер; в приложении, которое само восстановило кластер раньше, — переводится сервер того же старого кластера, недоступный тогда (на тот же корень). Результат в `operation.done`:

```json
{"cluster_id": "...", "old_cluster_id": "...", "cluster_name": "fam", "server": "vps1", "node_id": "...",
 "servers": [{"name": "vps1", "host": "203.0.113.5", "node_id": "...", "already": false}],
 "removed_ssh_keys": 1, "other_servers": 1, "others": ["vps3"]}
```

`server`/`node_id` — первый сервер; `already` — сервер перевёл прерванный запуск раньше; `failed` (только у `cluster.takeover`) — серверы, оставленные в прежнем кластере: `[{"name", "host", "code", "error"}]` (`code` — `ssh_auth_failed`, `host_key_mismatch`, `foreign_cluster`, `agent_too_old` или пусто); `others` — узлы кластера, на которые это приложение не входит (не восстановлены): их можно восстановить так же позже или удалить (`server.remove`). События: `operation.*` с шагами (поле `server`) и строками `log` (какие ключи теряют доступ). Ошибки: синхронно `bad_request`, `identity_passphrase_needed`, `identity_passphrase_wrong`, `identity_unsupported` (в `message` — адрес сервера), `busy` (раздел «Сети»); в операции — `ssh_auth_failed`, `no_sudo`, `host_key_mismatch`, `agent_too_old`, `foreign_cluster` (серверы из разных кластеров), `cancelled`, `failed`.

### `cluster.takeover`

Долгая операция (раздел 3). «Стать главным» (`docs/ADMINS.md`, п. 5.2): совладелец (второе устройство админа с входом на серверы), чьё главное устройство потеряно, переводит серверы на новый корневой ключ, созданный здесь, — без паролей: входит своим SSH-ключом, адреса, порты и ключи хостов берёт из записей `server_ssh` и своего списка серверов (без доверия при первом подключении). `{"operation_id": "take-1"}` (необязательно).

Ход: синхронизация со всеми узлами (если узлы отвергают ключ этого устройства — например, его уже отозвал тот, у кого главное устройство, — предупреждение в `log`, работа идёт с записями этого устройства); вход по SSH на все серверы; перевод одним набором записей, как у `cluster.recover`: записи этого устройства и серверов сливаются и переподписываются новым корнем (выдачи и `admin_info` не переносятся, `peering` — новая), на серверах снимаются все прежние ключи `kvn-cluster-*` (в том числе ключ потерянного устройства) и `kvn-admin-*`. Сервер, куда войти не удалось (ключ сняли, недоступен, ключ хоста не совпал, сервер в другом кластере), остаётся в прежнем кластере — он в `failed` и `others`; если не удалось ни одного — ошибка, ничего не меняется. Работает с активной сетью, внутри её места в списке: новый кластер собирается в `admins/<id>.takeover/`, затем прежний каталог `admins/<id>/` откладывается в `admins/<id>.previous-<время UTC>` и `admins/<id>.takeover/` занимает его место; ID сети в списке остаётся, другие сети не затрагиваются. Прерванная операция (сбой после перевода части серверов или между двумя переименованиями — тогда в `cluster.list` у сети `state: takeover`) продолжается повтором `cluster.takeover` на этой сети. В конце — `cluster.list_changed`.

Результат в `operation.done` — как у `cluster.recover` (`cluster_id` — новый, `old_cluster_id`, `servers`, `others`, `failed`, `removed_ssh_keys`); после него приложение — главное устройство нового кластера (`cluster.state`: `root: true`, `recovery` — с непереведёнными узлами: их можно восстановить `cluster.recover` с паролем или ключом хостера, или удалить); приложения семьи переходят на новый корень сами (два узла объявили его), остальные устройства админа теряют управление и добавляются заново. Потерянное устройство, если найдётся, до переведённых серверов не достаёт (у них новая учётная запись `kvn.peer` и нет его SSH-ключа): его команды заканчиваются `not_delivered` или `server_unreachable`; выход — `admin.leave`. События: `operation.progress` со `step` (шаги входа и `reroot`, поле `server`) и `log`. Ошибки: синхронно `not_admin` (нет кластера или это уже главное устройство), `no_ssh_key` (помощник), `busy` (в том числе по правилу раздела «Сети»); в операции — `no_servers` (нет серверов, куда входить), `ssh_auth_failed`, `host_key_mismatch`, `foreign_cluster`, `agent_too_old` (ни один сервер не перевёлся — код первой неудачи), `cancelled`, `failed`.

### Серверы

Сетевые методы админа (клиенты, устройства, приглашения, трафик, статус, `server.set`, `server.remove`) ходят к агентам **внутри VLESS** (`M3.md` п. 7.7, шаг M3.6): короткий туннель к узлу с учётными данными служебного пользователя из текущей записи `peering`, каждый запрос подписан ключом админа этого приложения. Если узел так не отвечает (агент до M3.6, порт не отвечает), ядро идёт по SSH, если приложение входит на сервер; в `log` каждой команды — строка `connected: vps1 inside VLESS, vps3 over SSH (inside VLESS: ...)`. Установка (`server.add`), обновление (`server.upgrade`), удаление kvn с сервера и восстановление (`cluster.recover`, `cluster.takeover`) — только по SSH. Каждый такой вход приводит строки ключей админов в `authorized_keys` root на сервере к записям (`docs/ADMINS.md`, п. 4.3): дописываются строки корня и совладельцев (их SSH-ключи из `admin_info`, подписанных корнем, при живой выдаче), убираются другие строки `kvn-admin-*`; чужие строки и `kvn-cluster-*` не трогаются, строка ключа, которым приложение вошло, не снимается никогда; файл заменяется атомарно и только если что-то изменилось. Неудача — предупреждение в `log`, не ошибка операции. Как входить на сервер (адрес, порт SSH, ключ хоста), записано в `server_ssh` — её пишут `server.add` и `server.upgrade`; приложение с SSH-ключом добавляет такие серверы к своему списку (`managed: true`), если их там нет (свой закреплённый ключ хоста главнее записи). Узлы из записей, на которые приложение не входит по SSH (`managed: false`), достаются внутри VLESS: доставка и `delivered to N of M` их считают.

### `server.add`

Долгая операция. Установка сервера по SSH (минуты).

```json
{"operation_id": "add-1", "host": "203.0.113.5", "port": 22, "user": "root", "password": "...",
 "identity_pem": "", "identity_passphrase": "", "host_key": "", "name": "vps1", "address": "", "vless_port": 443,
 "sni": "www.samsung.com", "dest": "", "skip_upgrade": false}
```

Обязателен только `host`. `name` — по умолчанию `host`; `address` — адрес для клиентов, по умолчанию `host`; `dest` — по умолчанию `sni:443`. Пустой пароль допустим, если ключ кластера уже работает (повторный запуск). Ключ входа `identity_pem` — закрытый ключ в любом формате, который читает `golang.org/x/crypto/ssh`: OpenSSH (новый формат; зашифрованный — `aes256-ctr` или `aes256-cbc` с bcrypt, как пишет `ssh-keygen`), PEM PKCS#1, PKCS#8 и SEC 1 (EC), в том числе со старым шифрованием OpenSSL (`Proc-Type: 4,ENCRYPTED`, DES/3DES/AES-CBC). Зашифрованный ключ открывается фразой `identity_passphrase`; без неё — `identity_passphrase_needed`, с неверной — `identity_passphrase_wrong`, обе синхронно: на сервер ничего не уходит, запрос можно повторить с фразой. Фраза для незашифрованного ключа не нужна и не мешает; без `identity_pem` — `bad_request`. Результат в `operation.done`:

```json
{"name": "vps1", "node_id": "...", "os": "Debian GNU/Linux 12 (bookworm)", "arch": "amd64",
 "existing": false, "warnings": [], "host_key": "SHA256:..."}
```

`existing` — найдена установка этого кластера, состояние сохранено. События: `operation.progress` со `step` (раздел 4), `log` (доверие ключу хоста), `download` (загрузка xray). Ошибки: синхронно `bad_request`, `identity_passphrase_needed`, `identity_passphrase_wrong`, `identity_unsupported`, `not_initialized`, `no_ssh_key` (помощник), `busy` (тот же `host:port` уже ставится); в операции — `ssh_auth_failed`, `no_sudo`, `host_key_mismatch`, `foreign_cluster`, `agent_binary_missing`, `xray_unavailable`, `cancelled`, `failed`.

### `server.list`

`{}` → `{"servers": [{"name": "vps1", "host": "203.0.113.5", "ssh_port": 22, "node_id": "...", "status": "active", "address": "203.0.113.5", "vless_port": 443, "sni": "www.samsung.com", "host_key": "SHA256:..."}]}`. `status` — `active`, `retiring`, `excluded` или `missing record`; `managed` — приложение входит на сервер по SSH (он в его списке: добавлен или восстановлен здесь либо, у приложения с SSH-ключом, описан записью `server_ssh`). Узлы из записей кластера, на которые приложение не входит (не восстановлены после восстановления через root), идут следом с `"managed": false` и без `host`: повседневное управление идёт к ним внутри VLESS, как к остальным (статус, роль, удаление); обновить агент и удалить kvn с такого сервера отсюда нельзя. Без сети.

### `server.status`

`{"name": "vps1"}` (`name` необязательно — все) → `{"servers": [{"name": "vps1", "problem": "", "error": "", "path": "vless", "managed": true, "outdated": false, "health": {...}}]}`. `problem` — пусто, `unreachable`, `agent_error` (с `error`) или `not_managed` (узел, на который приложение не входит по SSH и который не достаётся внутри VLESS: его агент старше M3.6 — по его отчёту — или канала нет; `health` — только из отчёта). Узел без SSH отсюда, ответивший внутри VLESS, — обычный сервер (`problem` пусто, `managed: false`); не ответивший и без отчёта — `unreachable`. `path` — как прочитан сервер: `vless` (внутри VLESS) или `ssh`; нет поля — не прочитан. `managed` — как в `server.list`. `outdated` — агент старше этого ядра: версия меньше или нет одной из `features` агентов этой версии (`reenroll`, `peers`, `enroll_obs`, `node_removal`, `admin_vless`); экран показывает «агент устарел». `health`: `node_id`, `agent_version`, `xray_version`, `xray_running`, `xray_users`, `cpu_percent`, `load1`, `mem_used`, `mem_total`, `disk_used`, `disk_total`, `uptime_sec`, `last_poll`, `last_error`, `cluster_id`, `features` (например, `["reenroll", "peers", "enroll_obs", "node_removal", "admin_vless"]`; `enroll_obs` — агент M3.3 и новее, реплицирует регистрации; `node_removal` — M3.5 и новее, читает надгробия узлов; `admin_vless` — M3.6 и новее, отвечает админу внутри VLESS) и `peers` — обмен записями этого сервера с каждым соседом (`docs/M3.md`, п. 3.6): `[{"node_id", "name", "last_sync", "in_sync", "error"}]`; `last_sync` — конец последнего удачного раунда (RFC 3339, нет поля — не было с запуска агента), `in_sync` — последний раунд удался и записи у обоих совпали, `error` — почему не удался последний раунд (`unreachable: ...`, `wrong_cluster: ...` — сосед на другом корневом ключе, `unauthorized: ...` — например, расходятся часы). `peers` нет у агентов M2 и пока у кластера нет записи `peering`. Если сервер прочитать не удалось (`problem` не пусто), `health` берётся из его последнего отчёта (`docs/M3.md`, п. 4.2 и 7.4), который хранит доступный сосед; тогда в `health` есть `via`: `{"node_id", "name", "report_time", "age_sec"}` — сосед, у которого взят отчёт, время отчёта по часам сервера (RFC 3339) и его возраст в секундах. Поля такого `health` — те же, `peers` — на момент отчёта, `cluster_id` — из записей админа. Отчёт проверяется подписью узла по записи `node` у админа; нет отчёта (соседи до M3.2 или недоступны) — `health` нет, как раньше. Подключается ко всем серверам сразу (внутри VLESS до 10 с, затем по SSH до 30 с на сервер); если запрошен один сервер и он недоступен — и к остальным, за его отчётом.

### `server.set`

`{"name": "vps1", "status": "excluded", "force": false}` → `{"name", "host", "ssh_port", "node_id", "status", "address", "vless_port", "sni", "host_key", "managed"}` (как в `server.list`). Статус сервера (`M3.md` п. 7.2): `active`; `excluded` (синоним `disabled`) — остаётся в кластере и в обмене, в профили не попадает, приложения уходят с него сразу; `retiring` (синоним `draining`) — последний кандидат. В записи — только три значения (агенты других значений не принимают). `name` — имя сервера или узла из записей, или ID узла. Перевод последнего активного сервера в другой статус — только с `force`. Ошибки: `bad_request`, `not_found`, `ambiguous`, `node_removed`, `last_server`, `not_delivered`, `rejected`; в `log` — доставка, как у других изменений.

### `server.remove`

`{"name": "vps1", "compromised": false, "keep_files": false, "force": false}` → `{"name", "node_id", "compromised", "uninstalled", "warnings": [], "devices"}`. Удаляет сервер из кластера (`M3.md` п. 7.3): надгробие узла с его именем и ключом (отчёты и регистрации узла остаются проверяемыми: его трафик за месяц считается, приложения, зарегистрированные через него, работают) доставляется остальным серверам и самому удаляемому; сервер, если доступен, лишается kvn (без `keep_files`; это root на сервере — только по SSH, даже если надгробие ушло внутри VLESS: без SSH — предупреждение в `warnings`; перед удалением строки ключей админов приводятся к записям, как при любом входе, — сами ключи остаются); из списка приложения он уходит в любом случае, запись `server_ssh` получает надгробие. Работает, когда сервер недоступен (`warnings` скажет, что kvn там остался; узел перестанет обслуживать, как только услышит об удалении от любого сервера M3.5). `compromised` — сервер мог быть взломан: надгробие без ключа, его счётчики, отчёты и регистрации удаляются на всех узлах и больше не принимаются, выпускается новая учётная запись узлов (`kvn.peer`, удаляемый её не получает); `devices` — сколько устройств, чьи учётные данные он знал (их стоит перевыпустить: `device.invite` с `reset`, статические ссылки — отзыв и новое устройство). Повтор для уже удалённого сервера (по имени или ID узла) — без изменений, но с `compromised` переводит удаление в «скомпрометирован». Удаление последнего активного сервера — только с `force`. `uninstall` принимается для совместимости (удаление файлов — по умолчанию). Ошибки: `not_found`, `ambiguous`, `last_server`.

### `server.upgrade`

Долгая операция. `{"operation_id": "up-1", "names": ["vps1", "vps2"]}` или `{"all": true}` → в `operation.done`: `{"upgraded": ["vps1", "vps2"], "failed": "", "not_started": []}`. Обновляет агента (и xray) серверов по одному (`M3.md` п. 7.5): шаги установщика без обновления системы, затем ждёт, пока агент ответит, xray заработает и обмен с каждым соседом пройдёт с совпавшими записями (до 2 минут); соседи, недоступные админу в начале или не обменивающиеся (агенты до M3), не ждутся. Останавливается на первой ошибке: операция завершается `operation.failed`, в сообщении — где остановилась, что обновлено и что не начато. Старый агент поверх нового не ставится (`agent_newer`). События: `operation.progress` со `step` (поле `server`, шаги — раздел 4), `log` (`upgrading vps2 (2 of 3)`), `download`. Перед обновлением приложение записывает `server_ssh` обновляемых серверов (если записи нет или она другая), после каждого — сверяет строки ключей админов. Ошибки: синхронно `bad_request`, `not_initialized`, `no_ssh_key` (помощник), `busy` (обновление уже идёт); в операции — `not_found`, `agent_binary_missing`, `agent_newer`, `node_removed`, `host_key_mismatch`, `ssh_auth_failed`, `xray_unavailable`, `cancelled`, `failed`.

### Клиенты

### `client.add`

`{"name": "alice", "quota_bytes": 50000000000, "expires_at": "2027-01-31", "max_devices": 2}` → `{"id": "c-...", "name": "alice", "status": "active"}`. Лимиты необязательны; `quota_bytes` — за календарный месяц (UTC), 0 — без лимита; `expires_at` — `YYYY-MM-DD` (00:00 UTC) или RFC 3339, `""`/`"none"` — бессрочно; `max_devices` — 0 без лимита. Ошибки: `bad_request`, `not_initialized`, `rejected`, `not_delivered`.

### `client.set`

`{"client": "alice", "quota_bytes": 0, "expires_at": "none", "max_devices": 3}` → `{"id", "name", "status"}`. Меняются только переданные поля. `client` — ID или уникальное имя (так и во всех методах ниже). Ошибки: `bad_request` (нечего менять), `not_found`, `ambiguous`, `rejected`, `not_delivered`.

### `client.list`

`{}` → `{"clients": [{"id", "name", "status", "devices", "max_devices", "quota_bytes", "expires_at", "policy_missing", "used_bytes", "period"}]}`. `used_bytes` — трафик всех устройств за `period` (`YYYY-MM`) на всех узлах, по счётчикам доступных серверов (с агентами M3.2 у каждого — счётчики всех узлов).

### `client.pause`

`{"client": "alice"}` → `{"id", "name", "status": "paused"}`. Узлы убирают устройства клиента из xray и рвут открытые соединения.

### `client.resume`

`{"client": "alice"}` → `{"id", "name", "status": "active"}`. Ошибки: `client_revoked`.

### `client.revoke`

`{"client": "alice"}` → `{"id", "name", "status": "revoked"}`. Навсегда.

### Устройства

### `device.add`

`{"client": "alice", "name": "phone", "type": "app", "invite": true, "invite_ttl_sec": 259200}` →

```json
{"device_id": "d-...", "name": "phone", "client_id": "c-...", "client": "alice", "type": "app", "links": [],
 "invite": {"device_id": "d-...", "link": "kvn://i/...", "expires_at": "2026-12-17T10:00:00Z"}}
```

С `invite` — одноразовая ссылка `kvn://` для приложения (данные для QR — сама ссылка, около 220 символов), учётных данных устройства в ней нет. Без `invite` — статические ссылки `vless://` по одной на сервер в `links` (`{"server", "node_id", "url"}`; содержат учётные данные). `type` — `app`, `router`, `third-party` (по умолчанию `app` с приглашением, иначе `third-party`); `invite_ttl_sec` — по умолчанию 72 ч. Ошибки: `not_found`, `ambiguous`, `client_revoked`, `device_limit`, `no_servers`, `bad_request`, `rejected`, `not_delivered`.

### `device.invite`

`{"device": "phone", "ttl_sec": 259200, "reset": false}` → `{"device_id", "link", "expires_at", "replaced": true, "reset": true, "replaced_enrolled_at": "..."}`. Новая ссылка для устройства, которое ещё не зарегистрировалось (прежняя перестаёт работать; `replaced`). С `reset: true` — и для зарегистрированного (переустановка, новый телефон, `docs/M2.md`, п. 3.3): устройство сохраняет ID, имя, клиента, лимиты и трафик, но получает новые учётные данные VLESS — установка, которая регистрировалась (и статические ссылки), сразу теряет доступ и видит в профиле `revoked`/`device_reset`; новую ссылку принимает новая установка. В ответе `reset` и `replaced_enrolled_at` (когда регистрировалась вытесненная установка; нет, если её не было); в `log` — предупреждение. Каждый сервер должен быть известен: доступен сам или недоступен, но доступный сервер с агентом M3.3 и новее обменивался с ним не больше 5 минут назад и последний отчёт недоступного (проверенный ключом узла) показывает, что он реплицирует регистрации (`docs/M3.md`, п. 3.6) — тогда в `log` строка `vps2: not reachable; its enrollments are known from vps1 (exchanged 12s ago)`. С `reset` каждый агент должен уметь перерегистрацию — у недоступного это видно из его отчёта. Ошибки: `device_enrolled` (зарегистрировано, а `reset` нет), `agent_too_old` (агент сервера не умеет перерегистрацию — сначала обновить сервер), `server_unreachable` (сервер недоступен и не известен через соседа), `no_servers`, `not_found`.

### `device.list`

`{"client": "alice"}` (необязательно) → `{"devices": [{"id", "name", "client_id", "client_name", "type", "created_at", "enrolled_at", "enroll_conflict", "invite_expires_at", "allowed", "block_reason"}]}`. `enrolled_at` — когда приложение зарегистрировалось по текущему приглашению (с агентами M3.3 и новее — действующая регистрация, известная любому узлу, `docs/M3.md`, п. 5.3; со старыми — наблюдение доступного узла); `enroll_conflict: true` (нет поля — `false`) — приглашением воспользовались две установки (на узлах, ещё не знавших друг о друге; признак утёкшей ссылки): одна из них потеряла доступ, лечится `device.invite` с `reset`; `invite_expires_at` — срок текущего приглашения; `allowed`/`block_reason` — решение политики (`client paused`, `quota exceeded`, …).

### `device.links`

`{"device": "router"}` → `{"device_id": "d-...", "links": [{"server", "node_id", "url"}]}` — статический конфиг `vless://` для роутеров и сторонних клиентов (содержит учётные данные).

### `device.revoke`

`{"device": "phone"}` → `{"device_id", "name"}`.

### Трафик

### `usage.list`

`{"period": "2026-12"}` (по умолчанию текущий месяц UTC) → `{"period": "2026-12", "rows": [{"period", "client_id", "client_name", "device_id", "device_name", "node", "up", "down"}]}`. По строке на устройство и узел; сортировка — клиент, устройство, узел. С агентами M3.2 и новее каждый сервер хранит счётчики всех узлов (из их отчётов, `docs/M3.md`, п. 4.2), так что строки всех узлов есть, даже если доступен один сервер; со всех доступных сливается по максимуму. Ошибки: `server_unreachable` (ни один сервер не ответил), `bad_request`.

### Ключи админов

### `admin.list`

`{}` → `{"admins": [{"id", "root", "revoked", "self", "name", "platform", "granted_at", "fingerprint", "ssh"}]}`. `name`, `platform` (`android`, `macos`, `cli`), `granted_at` — из записи `admin_info` ключа, подписанной корнем (`docs/ADMINS.md`, п. 4.5); такие же записи от других ключей не учитываются; нет записи — полей нет. `fingerprint` — ID ключа группами (`a1b2 c3d4 e5f6 0718`), как его сверяют люди. `ssh` — ключ может входить на серверы: корень всегда; другой ключ — совладелец, если его `admin_info` от корня несёт SSH-ключ и выдача жива; без него — помощник. Роль для экрана: `root` — «Главное устройство», `ssh` — «Совладелец», иначе — «Помощник». У отозванного ключа имя и платформа остаются (из надгробия `admin_info`), `ssh: false`.

### `admin.revoke`

`{"key": "...", "discard": false, "keep": ["node/<id>", ...]}` → `{"key", "discard", "records": ["client/c-...", "deletion of device/d-..."], "kept": ["client/c-..."], "dropped": [...], "ssh", "ssh_removed": ["vps1"], "ssh_pending": ["vps2"], "ssh_servers": [{"server", "ok", "error", "added", "removed"}]}`. Только корень; `key` — ID ключа или его имя. `records` — всё, что подписал ключ (последнюю версию сущности: и созданное им, и только изменённое, `docs/ADMINS.md` п. 2.1), `kept` — переподписанное корнем, `dropped` — исчезающее со всех серверов. Без `discard` переподписывается всё, кроме `admin_info`; `keep` без `discard` — `bad_request`. С `discard` — только записи из `keep` (`ref` пунктов `admin.revoke_plan` с `choice: true`; нет поля — выбор плана по умолчанию: серверы остаются, люди и устройства исчезают; `[]` — ничего, кроме служебных) и служебные `cluster`, `peering`, `server_ssh` (всегда); вместе с оставленной записью остаётся то, что ей нужно (`needs`: человек устройства, лимиты человека), в `log` — строка об этом; `ref`, который ключ уже не подписывал (запись изменил другой админ после плана), пропускается со строкой в `log`, служебный или `admin_info` — `bad_request`. Записи `admin_info`, подписанные отзываемым ключом, не переподписываются никогда (корень не подтверждает то, что другой ключ написал о ключах); корень подписывает надгробие `admin_info` ключа (имя и платформа остаются для списка, SSH-ключа нет). Затем снимается вход на серверы: строки ключей админов сверяются с записями на каждом сервере, куда приложение входит по SSH (`ssh_servers`). `ssh` — у ключа был вход на серверы (совладелец; у помощника SSH не трогается вовсе); тогда `ssh_removed` — серверы, где строки уже нет, `ssh_pending` — остальные серверы сети: строка уйдёт при следующем входе по SSH админа с входом на серверы (экран: «Ключ входа ещё на vps2»). Ошибки: `not_root`, `root_key_irrevocable`, `not_found`, `ambiguous`, `already_revoked`, `bad_request`, `not_delivered`, `rejected`.

### `admin.revoke_plan`

`{"key": "...", "discard": true}` → `{"key", "name", "fingerprint", "discard", "ssh", "items": [{"ref", "group", "kind", "id", "name", "client", "deleted", "keep", "choice", "needs"}]}` — что сделает `admin.revoke` (экран отзыва), после синхронизации с серверами. Только корень. `items` — записи, последнюю версию которых подписал ключ, по группам в этом порядке: `servers` (`node`; с `discard` по умолчанию остаются — «снимите, если не узнаёте сервер»), `people` (`client`, `policy`), `devices` (`device`; `client` — имя человека) — с `discard` по умолчанию исчезают, в том числе те, которые ключ только менял; `service` (`cluster`, `peering`, `server_ssh`) — остаются всегда; `admins` (`admin_info`, подписанные этим ключом) — не остаются никогда; `other` — виды, которых эта версия не знает (с `discard` по умолчанию исчезают). `keep` — переподпишется по умолчанию, `choice` — владелец может изменить (только с `discard`), `needs` — `ref` других пунктов, которые останутся вместе с этим. `deleted` — версия ключа — удаление (удалённый сервер или устройство). `ssh` — ключ входит на серверы. Ошибки: `not_root`, `root_key_irrevocable`, `not_found`, `ambiguous`, `already_revoked`.

### `admin.rename`

`{"key": "...", "name": "Mac mini"}` → элемент `admin.list` этого ключа. Новое имя устройства админа (новая версия `admin_info`, подписанная корнем); `key` — ID ключа или его нынешнее имя, в том числе корня. Имя — 1–32 байта UTF-8 без управляющих символов и пробелов по краям. Ошибки: `not_root`, `not_found`, `ambiguous`, `already_revoked`, `bad_request`, `not_delivered`, `rejected`.

### Второе устройство админа

Передача доступа (`docs/ADMINS.md`, разд. 3): главное приложение (корневой ключ) делает одноразовое приглашение `kvn://a/` (`admin.pair`); новое приложение открывает его, создаёт свой ключ админа и показывает запрос `kvn://r/` с отпечатком (`admin.join`), затем ждёт (`admin.join_wait`); главное проверяет запрос (`admin.inspect_request`), владелец сверяет отпечаток с экраном нового, и главное выдаёт доступ (`admin.grant`). Новое приложение, дождавшись выдачи на узле, само берёт записи и становится админом. Второе устройство бывает двух видов (`docs/ADMINS.md`, п. 4.2), выбор — при приглашении (`ssh`): **совладелец** — управление внутри VLESS и вход на серверы своим SSH-ключом (установка, обновление, удаление kvn, «стать главным» — `cluster.takeover`); **помощник** — только управление внутри VLESS. Новое устройство может отказаться от входа (`admin.join` с `ssh: false`), но не попросить его, если приглашение не предлагает.

### `admin.pair`

`{"name": "phone", "ssh": true, "ttl_sec": 3600}` → `{"pairing_id": "1a2b3c4d", "link": "kvn://a/...", "expires_at": "...", "ssh": true, "nodes": ["vps1", "vps2"]}`. Только корень. `ssh` — предложить вход на серверы (совладелец); по умолчанию `false` (помощник), экран показывает переключатель «Вход на серверы». Синхронизируется с серверами и кладёт в ссылку до трёх узлов, ответивших внутри VLESS (активные первыми), с параметрами VLESS + Reality, ID узла и учётными данными `kvn.peer`, а также имя сети, подсказку имени устройства (`name`, новое устройство может изменить) и секрет сопряжения. Ссылка (около 225 символов на один узел, 450 на три — QR версии 9–13) — данные для QR и «Поделиться»; кто её получил, может попросить доступ, поэтому главное приложение всё равно показывает отпечаток и просит подтверждение. `ttl_sec` — от 60 до 86400, по умолчанию 3600. Ошибки: `not_root`, `no_servers`, `server_unreachable` (ни один сервер не ответил), `agent_too_old` (ни один сервер не отвечает внутри VLESS: агенты старше M3.6), `bad_request`.

### `admin.pairings`

`{}` → `{"pairings": [{"pairing_id", "expires_at", "ssh", "name"}]}` — приглашения админа, ещё не использованные и не истёкшие. Без сети.

### `admin.pair_cancel`

`{"pairing_id": "1a2b3c4d"}` → `{"pairing_id", "cancelled": true}`. Запрос из отменённого приглашения — `pairing_invalid`. Ошибки: `not_found` (нет такого неиспользованного).

### `admin.inspect_request`

`{"request": "kvn://r/..."}` → `{"name", "platform", "key_id", "fingerprint", "ssh", "pairing_id", "valid", "error", "message"}` — для экрана подтверждения, без сети. Только корень. `ssh` — устройство получит вход на серверы: приглашение его предлагало и запрос несёт SSH-ключ (экран подтверждения: «…и входить на серверы как root»). `valid: false` — `admin.grant` откажет: `error` — его код (`pairing_invalid`, `pairing_expired`, `pairing_used`, `already_admin`, `already_revoked`), `message` — почему. Ошибки: `not_root`, `pairing_invalid` (это вовсе не запрос).

### `admin.grant`

`{"request": "kvn://r/...", "name": ""}` → `{"key", "fingerprint", "name", "platform", "ssh", "ssh_servers": [{"server", "ok", "error", "added", "removed"}]}`. Только корень. Проверяет запрос (код подлинности секретом своего приглашения, сеть, срок, одноразовость, ключ ещё не выдан и не отозван), синхронизируется, подписывает выдачу ключа и его `admin_info` (`name` — по умолчанию имя из запроса; у совладельца — с его SSH-ключом, а `admin_info` корня — с SSH-ключом этого приложения, если его там ещё нет: совладелец дописывает строку корня на серверы, которые ставит сам), отмечает приглашение использованным и доставляет на серверы (`log` — доставка). `ssh` — выдан вход на серверы; тогда строка ключа устройства дописывается на каждый сервер, куда приложение входит по SSH: `ssh_servers` — по серверу (`ok: false` — сервер недоступен по SSH, строка допишется при следующем входе любого админа с входом на серверы; экран итога: «вход на серверы: vps1, vps2»). Подтверждение владельца (сверка отпечатка) — до вызова. Ошибки: `not_root`, `pairing_invalid`, `pairing_expired`, `pairing_used`, `already_admin`, `already_revoked`, `bad_request`, `not_delivered` (выдача сохранена и уйдёт со следующей командой; новое приложение дождётся), `rejected`.

### `admin.inspect_link`

`{"link": "kvn://a/..."}` → `{"cluster_id", "cluster_name", "name", "expires_at", "expired", "ssh", "nodes": [{"address", "port", "sni"}]}` — что в приглашении админа, без сети (экран «Сеть «fam»…»); `name` — подсказка имени устройства. Ошибки: `pairing_invalid`.

### `admin.join`

`{"link": "kvn://a/...", "name": "Pixel", "ssh": false}` → `{"cluster_id", "cluster_name", "name", "platform", "request", "key_id", "fingerprint", "expires_at", "ssh"}`. `ssh`: нет поля — как предлагает приглашение; `false` — без входа на серверы (помощник); `true` — только если приглашение предлагает (иначе `bad_request`). С входом приложение создаёт и свой SSH-ключ (ed25519, комментарий `kvn-admin-<ID ключа>`), его открытая часть — в запросе; после выдачи он становится SSH-ключом приложения. Создаёт ключ админа этого приложения и ожидающее состояние (кластер ещё не создан: прерванное вступление не делает приложение «админом без данных»); `request` — запрос `kvn://r/` для главного приложения (QR, «Поделиться»), `fingerprint` — показать крупно. `name` — по умолчанию подсказка из приглашения; `platform` — `android` или `macos`. Та же ссылка ещё раз — тот же запрос. Вступление добавляет сеть рядом с остальными (`state: joining` в `cluster.list`) и делает её активной; `cluster.list_changed`; в ответе — `network` и `cluster_id`. Если вступление в ту же сеть уже ждёт, это то же вступление (та же ссылка — тот же запрос). Ошибки: `already_initialized` (это устройство уже управляет сетью из приглашения), `pairing_invalid`, `pairing_expired`, `busy` (идёт вступление в ту же сеть с другим приглашением — сначала `admin.join_cancel`; правило раздела «Сети»), `bad_request` (нет имени, `ssh: true` без предложения), `failed` (нет канала внутри VLESS).

### `admin.join_wait`

Долгая операция (раздел 3). `{"operation_id": "join-1", "id": "n-…"}` (оба необязательны; `id` — сеть, чьё вступление ждать, без него — активная). Ожидание привязано к своей сети и идёт в фоне, пока пользователь работает с другими сетями (правило `busy` раздела «Сети» его не задевает); по одному на сеть. В конце — `cluster.list_changed`; активная сеть не меняется. Ждёт выдачу: каждые 3 с спрашивает узлы приглашения внутри VLESS, подписывая запрос своим ключом (пока выдача не дошла, узел отказывает). Как только узел принял ключ, берёт у него все записи, проверяет их корневым ключом из приглашения и наличие своей живой выдачи, создаёт кластер приложения (ключ корня в настройках, своих серверов нет) и синхронизируется со всеми узлами. Узел, ответивший как другой узел, не в кластере или отдавший записи без выдачи, дальше не используется. Ждёт до конца срока приглашения и ещё 10 минут (выдача могла дойти до узлов позже). События: `operation.progress` с `join` (раздел 4) и `log`; в `operation.done` — состояние кластера (как `cluster.state`). Повторяется после перезапуска приложения (ожидание хранится). Ошибки: синхронно `not_found` (нет вступления; нет сети `id`), `already_initialized`, `busy` (ожидание этой сети уже идёт); в операции — `pairing_expired`, `wrong_cluster`, `clock_skew`, `server_unreachable` (ни один узел не ответил за всё время или все узлы непригодны), `cancelled` (`operation.cancel` или `admin.join_cancel`).

### `admin.join_cancel`

`{"id": "n-…"}` (`id` необязателен: без него — активная сеть) → `{"cancelled": true}`. Удаляет ожидающий ключ и состояние; идущее `admin.join_wait` завершится с `cancelled`. Сеть уходит из списка; если она была активной, активной становится первая из оставшихся. `cluster.list_changed`. Ошибки: `not_found`.

### `admin.leave`

`{"force": false}` → `{"aside": "admins/n-1a2b3c4d5e6f.previous-20261217T101500Z"}` (путь относительно `base_dir`). Забыть роль админа в активной сети: её каталог `admins/<id>/` переименовывается в `admins/<id>.previous-<время UTC>` (ничего не удаляется, файлы остаются зашифрованными), сеть уходит из списка, активной становится первая из оставшихся (если их нет — приложение «без кластера»); `cluster.list_changed`. Остальные сети не затрагиваются. Для отозванного устройства и найденного потерянного (`admin_key_refused`), для незаконченной настройки. Устройству с корневым ключом — только с `force: true` (без корня никто не сможет выдавать и отзывать ключи админов). Незаконченное восстановление (`state: recovering`) бросается так же, только с `force: true` (часть серверов могла уже перейти на его новый ключ). Ошибки: `not_initialized`, `bad_request` (корень или незаконченное восстановление без `force`), `busy` (в том числе по правилу раздела «Сети»).

### xray для серверов

### `xray.prepare`

Долгая операция. `{"operation_id": "x-1", "arch": ["amd64", "arm64"]}` (по умолчанию обе) → в `operation.done`: `{"assets": [{"arch": "amd64", "name": "Xray-linux-64.zip"}]}`. Заранее находит или скачивает архивы xray для узлов, чтобы `server.add` не ждал загрузки. События: `download`, `log`. Ошибки: `bad_request`, `busy`, `xray_unavailable`, `cancelled`.

### Профиль (клиент)

**Несколько подключений** (issue #17). Приложение хранит все принятые доступы — по одному на сеть (или на устройство сети); у каждого свой ключ устройства, своё состояние и свой закреплённый сервер. Одно из них **активное**: к нему относятся `profile.state`, `profile.refresh` без `id`, `vpn.start` без профиля, `vpn.config`, `vpn.select`, `vpn.servers`, проверка связи и события `profile.changed`. ID подключения — `a-` и 12 шестнадцатеричных цифр, он не меняется, пока подключение есть. Принятое приглашение добавляет подключение и делает его активным; переключить активное — `profile.use`, забыть подключение — `profile.remove`. Выбор и проверки серверов одного подключения в другом не видны: закреплённый сервер хранится в каждом подключении, итоги проверок (`vpn.servers`) при смене активного забываются.

Состояние профиля (результат `profile.accept`, `profile.refresh`, `profile.state` и `data.state` события `profile.changed`), без учётных данных:

```json
{"cluster_id": "...", "cluster_name": "fam", "device_id": "d-...", "device_name": "phone", "client_name": "alice",
 "status": {"state": "active", "reason": ""},
 "usage": {"period": "2026-12", "device_up": 1000, "device_down": 2000000, "client_used": 2001000},
 "quota_bytes": 50000000000, "expires_at": "2027-01-31T00:00:00Z",
 "nodes": [{"id": "...", "name": "vps1", "address": "203.0.113.5"}],
 "updated_at": "...", "root_changed_at": "...", "last_error": ""}
```

`status.state`: `active`, `paused`, `revoked`, `expired`, `over_quota`, `blocked`; `reason`: `client_paused`, `client_revoked`, `device_revoked`, `device_reset` (админ перевыпустил приглашение с `reset`: доступ перенесён в другую установку приложения), `expired`, `quota_exceeded`, `device_limit`, `policy_missing`, `client_missing`, `unknown`. `last_error` — почему не сработал собственный туннель устройства (тогда статус получен через пользователя регистрации). `updated_at` — когда состояние в последний раз получено от узла: у неактивных подключений оно может быть давним («по состоянию на»). `cluster_name` берётся из записи настроек кластера и после `cluster.rename` меняется со следующим обновлением.

### `profile.inspect`

`{"link": "kvn://i/..."}` → `{"cluster_id", "device_id", "expires_at", "expired", "nodes": [{"address", "port", "sni"}], "access_id"}` — что в ссылке, без сети (для экрана подтверждения). `access_id` — подключение, которое приглашение обновит (та же сеть и то же устройство или закончившееся подключение той же сети, см. `profile.accept`); нет поля — приглашение добавит новое подключение. Ошибки: `invite_invalid`.

### `profile.accept`

`{"link": "kvn://i/..."}` → состояние профиля. Регистрирует приложение как устройство приглашения (до 30 с) и **добавляет** подключение рядом с остальными; оно становится активным. Новое подключение получает новый ключ устройства — ключи разных подключений не совпадают никогда.

Вместо добавления обновляется уже сохранённое подключение той же сети (ID кластера из ссылки): того же устройства (например, новое приглашение с `reset`), а если такого нет — закончившееся (`revoked`, любая причина, в том числе `device_reset`). Обновляемое подключение сохраняет свой ID и ключ устройства; сначала идёт регистрация по новому приглашению, и только после успеха новый профиль заменяет прежний одной записью файла состояния — ошибка или отмена оставляют всё как было. Повтор той же ссылки после потерянного ответа использует тот же ключ: ключ неудавшейся регистрации хранится до следующего другого приглашения, поэтому повтор получает тот же ответ узла, а не `invite_used`. Повреждённое подключение (`storage_corrupt`) не сопоставляется и остаётся в списке (его можно удалить); повреждённый список подключений собирается заново из их каталогов.

События `profile.changed` и `profile.list_changed`. Пока VPN этого ядра работает (или запускается) с профилем подключения — `vpn_running`: приложение сначала останавливает VPN, а после принятия подключает его снова (через новое подключение; если принятие не удалось — через прежнее). VPN вне ядра (расширение на macOS) ядро не видит; его останавливает приложение. `replace` (до issue #17 — заменить работающий доступ) принимается для совместимости и ничего не меняет. Обновления профиля (`profile.refresh`) обновляемого подключения на время принятия ждут, чтобы не записать прежнее состояние поверх нового. Ошибки: `invite_invalid`, `invite_expired`, `invite_used`, `rate_limited`, `vpn_running`, `failed` (сеть; узел переведён на другой корневой ключ — нужна новая ссылка).

### `profile.list`

`{}` → `{"accesses": [{"id": "a-…", "active": true, "added_at": "...", "state": <состояние профиля>}, ...], "active": "a-…"}` — подключения в порядке добавления, без сети: состояния сохранённые, по состоянию на `state.updated_at`. Подключение, чьи файлы не читаются, — с `"error": {"code": "storage_corrupt", "message"}` вместо `state`. Нет подключений — пустой список и `"active": ""`. Обновить неактивные — `profile.refresh` с `id`: приложение делает это, когда открыт список подключений; фоновых туннелей ко всем сетям нет. Ошибки: `storage_corrupt` (список не читается).

### `profile.use`

`{"id": "a-…"}` → как `profile.list`. Делает подключение активным: профиль, VPN и проверка связи дальше идут через него. События `profile.changed` (состояние нового активного) и `profile.list_changed`; уже активное — без изменений и событий. Пока VPN этого ядра работает с профилем подключения — `vpn_running`: приложение останавливает VPN, переключает и, если VPN был включён, подключает его снова — одинаково на всех платформах. Ошибки: `bad_request` (нет `id`), `not_found`, `vpn_running`.

### `profile.remove`

`{"id": "a-…"}` → как `profile.list`. Забывает подключение на этом устройстве: его каталог (состояние, ключ устройства, закреплённый сервер) удаляется. Запись устройства в той сети не удаляется — она принадлежит админу той сети (он может отозвать устройство); подключиться снова можно только по новому приглашению. Если подключение было активным, активным становится первое из оставшихся (если их нет — подключений нет, `profile.state` отвечает `not_enrolled`) и приходит `profile.changed`; всегда — `profile.list_changed`. Удалить активное, пока VPN этого ядра работает с его профилем, нельзя (`vpn_running`); приложение выключает VPN и после удаления само его не включает. Ошибки: `bad_request`, `not_found`, `vpn_running`.

### `profile.refresh`

`{"server": "vless:...", "id": "a-…"}` (оба необязательны) → состояние профиля. Обновляет профиль подключения `id` (без него — активного). Активное — через работающий VPN, если он запущен с его профилем, иначе через временные туннели к узлам по очереди — первым `server` (только для активного: так приложение на macOS адресует проверку доступа узлу, через который работает расширение), без него — последний рабочий узел; если туннель устройства не работает — статус через пользователя регистрации. Неактивное — всегда через временные туннели. Если узел отвечает, что ключ этой установки вытеснен перевыпуском приглашения (`device_reset`), это не ошибка: состояние `revoked` с причиной `device_reset`. Событие `profile.changed` — только для активного подключения. Ошибки: `not_enrolled`, `not_found` (нет подключения `id`), `node_refused`, `failed`.

### `profile.state`

`{}` → сохранённое состояние активного подключения, без сети. Ошибки: `not_enrolled`, `storage_corrupt`.

### Раздельное туннелирование

Что идёт через VPN, а что напрямую (`docs/M5.md`). Настройки — **у каждого подключения свои**, хранятся только на устройстве (`client/<id>/routing.json`, зашифрован, как остальные файлы данных; импортированные списки — `client/lists/<sha256 текста>`, последние удачные копии скачанных списков — `client/lists/<sha256 ключа>`, ключ — `preset:<ID>` или `url:<формат> <ссылка>`; копии общие для подключений), на узел не уходят. Нет файла — настройки по умолчанию (`mode` = `network`), перевода хранилища не нужно (версия 3). Удаление подключения удаляет его настройки; файлы списков, на которые не ссылается ни одно подключение, удаляются.

Источники списка: импортированный файл (`file`), **пресет** из каталога приложения (`preset`; `docs/M5.md`, п. 7: `ru-direct` — российские сайты и сервисы (домены и сети, где они размещены), напрямую; `ru-direct-ip` — все сети России, напрямую, для приложений без имени; `ru-blocked` — заблокированное и закрытое для России, через VPN; `ru-blocked-full` — полный список заблокированного, через VPN, большой) и **список по ссылке** (`url`, формат — как в `routing.parse`). `ru-direct` и `ru-blocked` лежат в приложении снимком и действуют сразу, без узла; `ru-direct-ip`, `ru-blocked-full` и списки по ссылке начинают действовать после первой загрузки. Из скачанного (пресеты и списки по ссылке) ядро убирает то, что списку решать нельзя: имена особого назначения (`.invalid` — в том числе служебные имена kvn, `.local`, `.localhost`, `.arpa`, `.test`, `.example`, `.internal`, `.lan` и др.) и сети особого назначения (частные, CGNAT, link-local, multicast, документационные и прочие зарезервированные); из правил «напрямую» всех списков — адреса известных публичных DNS-резолверов (сеть, где он лежит, делится вокруг него). Свой трафик ядра (DNS движка, запросы к узлу) от списков не зависит вовсе: у него служебные правила раньше всех списков (`docs/M5.md`, п. 17.7).

**Загрузка — только через туннель**: через работающий движок, если VPN ядра включён с этим подключением (соединение принудительно идёт в исходящий `proxy`, что бы ни говорили правила; имя источника разрешает узел), иначе через временный туннель к первому узлу подключения, который отвечает через него; напрямую — никогда (нет туннеля — `server_unreachable`, и ничего не скачивается). Ограничения: только `https` с проверкой сертификата, до 3 перенаправлений и только на `https`, узел — не частный и не локальный (как у `url_refused`), до 8 МиБ после распаковки, `gzip` со сжатием не больше чем в 20 раз, 60 с на загрузку и 20 с без данных, затем пределы `limits` (список больше предела не действует целиком, а не обрезается). Повторные загрузки — с `If-None-Match`/`If-Modified-Since`.

**Расписание**: включённые у активного подключения списки по ссылке и пресеты обновляются раз в 24 ч ±1 ч, пока VPN ядра включён с этим подключением или интерфейс на экране (`vpn.monitor`), кроме режима «Всё через VPN»; таймеры не будят устройство. Неудача — последняя удачная копия остаётся в силе (повтор не раньше чем через час); через 14 дней без обновления список «давно не обновлялся» (`stale`), но действует. Ссылки и записи списков не пишутся в журналы и события.

**Правила сети** (`docs/M5.md`, п. 4) задаёт админ (`cluster.routing_set`): запись `routing` приходит с профилем от узлов, которые её отдают (агент с `routing` в `features`), проверяется корневым ключом и хранится с остальными записями в файле состояния подключения (зашифрован). Записи сливаются по LWW: ответ узла без записи (агент до M5.4) ничего не убирает, надгробие убирает. Запись, которую эта версия не читает (новый режим или действие), не действует (`network_unreadable`). Списки сети: пресет — из снимка или копии устройства, как свой; пресета нет в этой версии — этот список пропускается (`unknown_preset`), остальные действуют; список по ссылке устройство качает через туннель так же, как свои (тот же кэш, расписание и пределы; ссылка, с которой устройство не качает, — `url_refused`); записи из правил сети теряют имена и сети особого назначения, как скачанное. Копии списков сети не удаляются, пока на них ссылаются правила сети какого-нибудь подключения.

Ядро компилирует настройки в правила движка — профиль `vpn.config` и профиль, с которым ядро запускает VPN, несут поле `routing` (формат `core/profile`: `{"default": "proxy|direct", "bypass_lan": true, "rules": [{"action": "proxy|direct|block", "domains": [...], "cidrs": [...]}]}`, первое совпадение выигрывает). Порядок: «Мои сайты» (подряд идущие записи с одним действием — одно правило), затем включённые списки устройства по порядку, затем списки сети (списки по ссылке и записи — в порядке правил сети, затем пресеты в порядке каталога, как у устройства), затем умолчание режима. Режимы: `all` — всё через VPN, списки не действуют, и списки сети тоже (профиль без `routing`, ровно как в M2); `except` — по умолчанию через VPN; `only` — по умолчанию напрямую; `network` («Как задано в сети», по умолчанию) — режим из правил сети, а если правил нет или режима в них нет — `all`. Владелец устройства может выбрать любой режим (решение 1 `docs/M5.md`): в `except` и `only` списки сети действуют после его собственных. Локальная сеть всегда напрямую. Имена разрешает резолвер той же дороги, что и соединение: имя, которое идёт через VPN, в локальную сеть не уходит (`docs/M5.md`, п. 8.2).

Записи (`entry` «Моих сайтов» и строки списков): `example.com` — домен и поддомены (`*.example.com` и `.example.com` — то же), `full:`, `domain:`, `keyword:`, `regexp:` — как в xray, международные имена переводятся в punycode, у URL берётся узел; адрес или сеть IPv4/IPv6. `geosite:`, `geoip:`, `ext:` не принимаются.

### `routing.get`

`{"id": "a-…"}` (`id` необязательно — активное подключение) → настройки и итог компиляции, без обращения к узлу:

```json
{"id": "a-…", "mode": "except", "mode_effective": "except",
 "network": {"mode": "except", "updated_at": "2026-12-19T08:00:00Z",
             "lists": [{"id": "sites-direct", "name": "Сайты напрямую", "action": "direct", "source": "inline",
                        "entries": ["bank.example.ru", "пример.рф"], "domains": 2, "cidrs": 0, "active": true},
                       {"id": "url-1", "name": "lists.example.org", "action": "proxy", "source": "url", "host": "lists.example.org",
                        "domains": 0, "cidrs": 0, "active": false, "error": "not_loaded", "loading": true},
                       {"id": "kz-direct", "action": "direct", "source": "preset", "preset": "kz-direct", "domains": 0, "cidrs": 0,
                        "active": false, "error": "unknown_preset", "error_message": "routing: no such preset in this version"}]},
 "device": {"rules": [{"entry": "bank.example.ru", "action": "proxy"}],
            "lists": [{"id": "my", "name": "lists.example.org", "action": "proxy", "enabled": true, "source": "url",
                       "url": "https://lists.example.org/blocked.txt", "domains": 1180, "cidrs": 0, "active": true,
                       "updated_at": "2026-12-18T10:00:00Z",
                       "update_error": {"code": "fetch_failed", "message": "HTTP status 503", "at": "2026-12-19T10:00:00Z"}},
                      {"id": "big", "name": "Мой список", "action": "direct", "enabled": true, "source": "file", "file": "<sha256>",
                       "domains": 90000, "cidrs": 0, "active": false, "error": "limit_exceeded",
                       "error_message": "the lists together exceed the limits: ...", "limit": {"what": "domains", "value": 100500, "max": 100000}},
                      {"id": "ru-direct", "action": "direct", "enabled": true, "source": "preset", "preset": "ru-direct",
                       "domains": 892, "cidrs": 0, "active": true, "updated_at": "2026-12-18T18:24:23Z", "snapshot": true}]},
 "presets": [{"id": "ru-blocked", "action": "proxy", "heavy": false, "snapshot_at": "2026-12-18T18:24:23Z", "domains": 771, "cidrs": 929,
              "every_hours": 24, "hosts": ["community.antifilter.download", "raw.githubusercontent.com"]}],
 "totals": {"domains": 2073, "cidrs": 0, "keywords": 0, "regexps": 0},
 "limits": {"domains": 100000, "cidrs": 30000, "keywords": 256, "regexps": 32, "rules": 1000, "lists": 16, "file_bytes": 8388608},
 "direct": true, "actions": {"proxy": true, "direct": true},
 "summary": {"mode": "except", "mode_effective": "except", "rules": 1, "lists": 3, "lists_active": 2, "domains": 2073, "cidrs": 0,
             "presets": ["ru-direct"], "list_hosts": ["lists.example.org"],
             "network_mode": "except", "network_lists": 3, "network_presets": ["kz-direct"], "network_list_hosts": ["lists.example.org"]}}
```

`mode` — выбор владельца устройства, `mode_effective` — что действует. `network` — правила сети, `null`, если сеть их не задаёт (или удалила): `mode` — режим сети для устройств с `network` (`""` — сеть его не задаёт), `updated_at` — когда админ подписал эту версию, `lists` — списки сети в том порядке, в каком действуют, только для чтения: `source` — `preset`, `url` или `inline` (записи в самих правилах; `entries` — как их читает человек), у списка по ссылке — только узел (`host`), не ссылка; `active`, `error`, `error_message`, `limit` и состояние загрузки — как у списков устройства, `error` ещё `url_refused` (устройство с этой ссылки не качает) и `unsupported` (действие, которого эта версия не знает). `network_unreadable` — у сети есть правила, которые эта версия не читает (они не действуют; обновите приложение). `rules` — «Мои сайты» как введены. Списки — в том порядке, в каком действуют (`routing.set`, «Порядок»). У списка: `source` — `file`, `preset` или `url`; `active` — его правила действуют (включён, режим применяет списки, содержимое есть, пределы не превышены); `error` — почему включённый список не действует: `limit_exceeded` (с `limit`: какой предел, значение и предел — список один или вместе со списками перед ним больше предела), `not_loaded` (список по ссылке или `ru-blocked-full` ещё не скачан; если загрузка не удалась — причина в `update_error`), `file_missing` (файл импорта не читается), `unknown_preset` (пресета нет в этой версии); `error_message` — то же по-английски. У пресетов и списков по ссылке ещё: `updated_at` — по состоянию на когда действующее содержимое (последняя удачная загрузка или дата снимка), `snapshot` — действует снимок из приложения, `stale` — не обновлялся 14 дней (но действует), `loading` — сейчас скачивается, `update_error` — последняя загрузка не удалась (`{"code", "message", "limit", "at"}`; `code`: `server_unreachable` — ни один узел не ответил через туннель, `url_refused`, `fetch_failed`, `limit_exceeded`, `list_invalid` — не разобрался, `cancelled`); копия, если есть, действует. `presets` — каталог пресетов этой версии (как `routing.presets`, без `notice`). `totals` — размеры скомпилированных правил (вместе со списками сети). `direct` — часть трафика (кроме локальной сети) идёт напрямую: статус и уведомление говорят «часть трафика напрямую». `actions` — есть ли действующее правило «через VPN» (`proxy`) и «напрямую» (`direct`): экран подсказывает, если режиму нечего делать (в «кроме выбранного» ничего не идёт напрямую, в «только выбранное» — через VPN). `summary` — то, что можно класть в диагностику: режимы, числа, ID включённых пресетов и узлы включённых списков по ссылке, то же о правилах сети (`network_mode`, `network_lists`, `network_presets`, `network_list_hosts`), без записей и без ссылок целиком (`docs/M5.md`, п. 13.1). Ошибки: `not_enrolled`, `not_found`, `storage_corrupt` (файл настроек не читается; VPN тогда работает без раздельного режима — всё через VPN; `routing.set` записывает настройки заново).

### `routing.set`

`{"id": "a-…", "mode": "except", "rules": [{"entry", "action"}], "lists": [{"id", "name", "action", "enabled", "file" | "text" | "preset" | "url", "format"}]}` → как `routing.get`. `id` необязательно (активное подключение); отсутствующие поля не меняются, переданные заменяются целиком. `action` — `proxy` или `direct`. У списка ровно один источник:

- `file` — уже сохранённый файл (его ID из `routing.get`);
- `text` — новый импорт: содержимое файла строкой (до 8 МиБ), `format` — `auto` (по умолчанию), `domains`, `cidrs`, `amnezia`, `v2fly` (как в `routing.parse`); ядро разбирает его, хранит разобранное содержимое и ставит в `file` SHA-256 текста;
- `preset` — ID пресета из каталога (`routing.presets`); `id` списка — ID пресета (можно не передавать), `action` — действие пресета (можно не передавать; другое — `bad_request`); название — в интерфейсе по ID;
- `url` — список по ссылке (неподходящая — `url_refused`), `format` — как у `text`, `name` по умолчанию — узел ссылки. Одна ссылка — один список в подключении.

`id` списка — непустая строка до 64 байт, уникальная в подключении. **Порядок**: сначала списки устройства из файлов и по ссылке в порядке запроса, затем пресеты в порядке каталога — `ru-blocked`, `ru-blocked-full`, `ru-direct`, `ru-direct-ip` (заблокированное раньше российского: заблокированный сайт в `.ru` или в сети России идёт через VPN, хотя `ru-direct` отправляет `.ru`, а `ru-direct-ip` — сети России напрямую; `docs/M5.md`, пп. 17.6, 17.7); `routing.get` отдаёт списки в этом порядке. Проверяет пределы: включённые списки с содержимым (файлы, пресеты со снимком или копией, скачанные списки по ссылке) вместе с «Моими сайтами» должны в них уложиться, иначе `limit_exceeded`, и ничего не сохраняется; ещё не скачанный список проверяется после загрузки (не помещается — не действует, `error` = `limit_exceeded`). Сохраняет и шлёт `routing.changed`; если VPN этого ядра работает с этим подключением — перезапускает движок с новыми правилами в том же TUN (как при смене настроек сервера, но без `vpn.server` и `vpn.state`: это не смена сервера, для платформы VPN не выключался). Включённые списки без содержимого (новый список по ссылке, `ru-blocked-full`, `ru-direct-ip`) ядро сразу начинает качать в фоне: в ответе у них `loading`, дальше — `routing.updating` и `routing.updated`. Ошибки: `bad_request` (режим, действие, запись, ID, нет файла, нет пресета, не один источник), `url_refused`, `limit_exceeded`, `list_invalid`, `not_enrolled`, `not_found`.

### `routing.parse`

`{"text": "...", "format": "auto"}` → `{"format": "domains", "domains": 3, "cidrs": 1, "keywords": 0, "regexps": 0, "skipped": 1, "includes": 0, "samples": ["domain:example.ru", ...]}` — предпросмотр импорта без сохранения. Форматы (`docs/M5.md`, п. 6.1): `domains` — по записи в строке, в том числе адреса, сети и строки hosts (`0.0.0.0 example.com`); `cidrs` — только адреса и сети; `amnezia` — JSON AmneziaVPN `[{"hostname", "ip", "ips"}]` (адреса рядом с доменом не берутся); `v2fly` — `domain-list-community` (атрибуты `@…` отбрасываются, строки `include:` пропускаются и считаются в `includes`). `auto`: JSON-массив — `amnezia`, строки `include:` или атрибуты — `v2fly`, иначе `domains` (`cidrs`, если доменов нет). Комментарии `#` и пустые строки пропускаются; `skipped` — строки, которые не разобрались; `samples` — до 10 первых записей. Ошибки: `list_invalid`, `limit_exceeded` (файл больше 8 МиБ или список сам больше пределов), `failed` (неизвестный формат).

### `routing.export`

`{"id": "a-…"}` → `{"text": "# kvn: my sites\n# proxy\nexample.com\n..."}` — «Мои сайты» в текстовом формате (по записи в строке; перед каждой группой записей с одним действием — комментарий с действием). Ошибки: `not_enrolled`, `not_found`, `storage_corrupt`.

### `routing.check`

`{"id": "a-…", "query": "https://example.ru/x"}` → `{"query": "example.ru", "kind": "domain", "action": "direct", "via": "device_list", "list": "ru-direct", "preset": "ru-direct", "entry": "domain:ru", "by_name": true}` — куда пойдёт имя, адрес или URL по тем же скомпилированным правилам, что у движка (без сети и без движка). `kind` — `domain` или `ip`. `via`: `lan` (локальная сеть, только для адресов), `device_rule` («Мои сайты»), `device_list`, `network_list` (список из правил сети), `default` (ни одно правило не совпало — умолчание режима); `list` и `name` — ID и имя решившего списка; `preset` — ID пресета, если решил пресет (устройства или сети; интерфейс называет его по-своему); `entry` — совпавшая запись. `by_name` — решила доменная запись; движок видит имя только у TLS, HTTP и QUIC, поэтому для имени с `via` = `default` интерфейс поясняет, что приложения, которые подключаются без имени, пойдут по адресу. Сопоставление — как у xray (тест сверяет с маршрутизатором xray). Ошибки: `bad_request` (не имя, не адрес и не URL), `not_enrolled`, `not_found`.

### `routing.presets`

`{}` → `{"presets": [{"id", "action", "heavy", "snapshot_at", "domains", "cidrs", "every_hours", "hosts"}], "notice": "..."}` — каталог пресетов этой версии приложения (`docs/M5.md`, п. 7) в порядке, в каком они действуют. `heavy` — большой (десятки МБ памяти движка), качается при включении; `snapshot_at`, `domains`, `cidrs` — снимок в приложении (нет у `ru-blocked-full` и `ru-direct-ip`); `every_hours` — период обновления; `hosts` — откуда он берётся. `notice` — источники и их лицензии (`core/routing/presets/data/NOTICE.txt`, по-английски: тексты лицензий дословно); интерфейс показывает его рядом с пресетами. Без сети.

### `routing.update`

Долгая операция (раздел 3). `{"operation_id", "id": "a-…", "force": true}` (всё необязательно; без `id` — активное подключение) → в `operation.done`: `{"id": "a-…", "lists": [{"id", "updated", "error"}]}` — по каждому скачанному списку, как в `routing.updated`. Скачивает через туннель (раздел «Раздельное туннелирование») включённые списки по ссылке и пресеты подключения и списки по ссылке и пресеты из правил сети (их `id` в итоге — `network:<ID списка сети>`; список, который есть и у устройства, и у сети, качается один раз): с `force` — все (кнопка «Обновить списки»; запросы и тогда условные — неизменившийся источник заново не скачивается), без — только те, которым пора по расписанию. Нечего скачивать — пустой `lists`. Неудача одного списка — его `error`, не ошибка операции; изменившееся содержимое сразу действует (как после `routing.set`). Загрузки приложения идут по одной: операция ждёт идущего обновления по расписанию. События: `operation.progress` с `download` (`{"asset": "<ID списка>", "done", "total"}`; `total` = -1, если размер неизвестен), `routing.updating`, `routing.updated`. Ошибки: синхронно `not_enrolled`, `not_found`, `busy` (операция уже идёт); в операции — `storage_corrupt`, `cancelled`.

### `routing.apps_get`

`{}` → `{"mode": "exclude", "packages": ["org.example.bank"], "limits": {"packages": 1000}}` — какие приложения идут через VPN (Android, `docs/M5.md`, п. 10.1). Настройка **одна на устройство**, не у подключения (`client/apps.json`, зашифрован; нет файла — `all` без приложений); подключение для неё не нужно. `mode`: `all` — все приложения через VPN (по умолчанию); `exclude` — все, кроме `packages`; `only` — только `packages`. Приложение kvn само всегда вне своего VPN (`exclude` — платформа добавляет его к исключённым, `only` — его нет среди включённых). `packages` — имена пакетов, отсортированы, без повторов; в режиме `all` хранятся, чтобы выбор вернулся с режимом. Ядро только хранит настройку: служба VPN читает её при каждой сборке TUN (в том числе при запуске без интерфейса — always-on, восстановление) и применяет через `VpnService.Builder`; пакеты, которых нет на устройстве, пропускаются, а если в режиме `only` не установлено ни одно из выбранных приложений, через VPN идут все приложения (как `all`), и экран приложений говорит об этом. Пакеты не пишутся в журналы и не попадают в диагностику. Ошибки: `storage_corrupt` (файл не читается; служба VPN тогда пускает через VPN все приложения; `routing.apps_set` записывает настройку заново).

### `routing.apps_set`

`{"mode": "only", "packages": ["org.example.bank"]}` → как `routing.apps_get`. Отсутствующие поля не меняются, переданные заменяются целиком. Имя пакета — как в Android: не меньше двух частей через точку, каждая начинается с латинской буквы, дальше буквы, цифры и `_`; не длиннее 255. Сохраняет и шлёт `routing.apps_changed`; если VPN включён, служба VPN Android пересобирает TUN с новыми списками — открытые соединения рвутся (интерфейс предупреждает «VPN переподключится»). Ошибки: `bad_request` (режим, имя пакета), `limit_exceeded` (больше 1 000 пакетов), `apps_empty` (режим `only` без приложений); ничего не сохраняется.

### VPN

### `vpn.start`

```json
{"mode": "proxy", "socks_listen": "127.0.0.1:1080", "http_listen": "", "tun_fd": 0, "mtu": 0,
 "log_level": "none", "health_interval_sec": 0, "health_url": "", "memory_limit_mb": 0,
 "stats_interval_sec": 1, "profile": null, "server": "", "prefer": "", "tun_dns": "", "direct_dns": []}
```

`mode`: `proxy` (локальные SOCKS5/HTTP; нужен `socks_listen` или `http_listen`) или `tun` (`tun_fd` — дескриптор TUN от платформы; движок делает dup, исходный остаётся у вызывающего). `profile` — профиль движка (JSON `core/profile`); в `kvncore` без него берётся профиль активного подключения, в `kvntunnel` он обязателен. `stats_interval_sec`: по умолчанию 1, -1 — без событий `vpn.stats`. `log_level`: `none`, `error`, `warning`, `info`, `debug`. `server` (необязательно): `""` — автоматический выбор, ID сервера профиля (`vless:<node-id>`) — закрепить этот сервер; выбор запоминается (как `vpn.select`); без поля — запомненный выбор (сервер, которого больше нет в профиле, — автоматический). Неизвестный сервер — `bad_request`. `tun_dns` (необязательно, только `tun`) — адрес DNS-сервера, который платформа дала TUN (Android с M5 — `172.19.0.2`, как macOS): TCP 853 к нему (DNS-over-TLS, на который движок не отвечает) сразу отвергается — правилом раньше локальной сети, — и система переходит на обычный DNS, который отвечает движок (`docs/M5.md`, п. 8.2); порт 53 к любому адресу движок перехватывает и без этого поля. `direct_dns` (необязательно, macOS) — адреса DNS-серверов основной физической сети (IP-литералы, можно с портом: `192.0.2.53`, `[2001:db8::53]:53`, не больше 8) для имён, которые при раздельном режиме идут напрямую; запросы к ним идут мимо туннеля. `["tunnel"]` — резолвер локальной сети неизвестен (расширение macOS не смогло прочитать адреса): все имена разрешаются через туннель, соединения по-прежнему идут по правилам (`docs/M5.md`, п. 17.9); вместе с адресами — `bad_request`. Без поля такие имена разрешает системный резолвер процесса движка (на Android процесс исключён из своего VPN). `memory_limit_mb` — мягкий предел памяти Go для движка без правил; при каждом запуске движок прибавляет к нему запас на правила профиля (около 1 МБ на тысячу доменов и 0,5 МБ на тысячу сетей), чтобы большие списки не держали сборщик мусора в постоянной работе. `prefer` (необязательно) — сервер, с которого начать в автоматическом режиме (расширению macOS приложение передаёт последний рабочий узел; `kvncore` знает его сам: профиль устройства начинается с него). → состояние VPN:

```json
{"state": "running", "last_error": "", "mode": "proxy", "source": "enrolled", "started_at": "...", "link": "up",
 "server": {"id": "vless:1a2b...", "name": "vps-ams", "pinned": false, "reason": "failover",
            "from_id": "vless:3c4d...", "from_name": "vps-fra", "since": "..."},
 "stats": {"uplink": 0, "downlink": 0, "direct_uplink": 0, "direct_downlink": 0}}
```

`source`: `enrolled` (профиль приглашения) или `request`. `link` (только пока VPN работает и за связью следят) — `checking`, `up` или `down`, как в событии `vpn.link`. `server` (пока VPN работает) — сервер движка: `pinned` — закреплён пользователем; `reason`, `from_*`, `since` — как и когда движок пришёл на него (`start`, `failover`, `user`, `profile`; `from_*` — прежний сервер, если это другой). `stats` — с запуска VPN, через все переключения. События: `vpn.state`, `vpn.stats`, `vpn.health`, `vpn.link`, `vpn.server`. Ошибки: `bad_request`, `not_enrolled`, `no_profile`, `vpn_running`, `vpn_start_failed`. Android: дескриптор — от `VpnService.Builder.establish()`, `mtu` — тот же, что у TUN. Сокеты движка не должны попасть в собственный TUN: приложение kvn исключает себя из VPN (`addDisallowedApplication`, `docs/M2.md`, п. 7.1) и протектор не ставит; встраивающему, чей процесс не исключён, нужен `SetSocketProtector` до `vpn.start` (имя узла тогда тоже надо разрешать мимо туннеля, а для раздельного режима — передавать `direct_dns`: с протектором системный резолвер xray на Android не работает, `docs/M5.md`, п. 17.2).

### `vpn.stop`

`{}` → состояние VPN. Остановленный VPN — не ошибка.

### `vpn.state`

`{}` → состояние VPN со счётчиками.

### `vpn.check`

`{}` → состояние VPN (как `vpn.state`, с `link`). Проверяет связь с узлом сейчас (или ждёт идущей проверки) и отвечает её итогом, до 40 с. Без слежения за связью (VPN выключен; в `kvncore` — профиль из запроса) отвечает сразу. Платформа зовёт его, когда пользователь открыл приложение.

### `vpn.monitor`

`{"foreground": true}` → состояние VPN. Говорит ядру, виден ли интерфейс: на переднем плане связь подтверждается каждые 15 с (если трафик и так получает ответы — не чаще), в фоне — раз в 15 минут. Значение действует и на следующие запуски VPN; по умолчанию `false`.

### `vpn.select`

`{"server": "vless:1a2b..."}` → состояние VPN. Выбор сервера: `""` — автоматически, ID сервера профиля — закрепить его. Выбор запоминается (`kvncore` — в состоянии активного подключения, `client/<id>/state.json`, у каждого подключения свой; `kvntunnel` — в памяти процесса, приложение передаёт его в `vpn.start`). При работающем VPN действует сразу: закреплённый сервер, если движок работает с другим, — переключение (`vpn.server` с `user`); автоматический режим при отсутствии связи (`link` = `down`) — проверка связи сейчас и, если узел так и не отвечает, переход на отвечающий. Действие пользователя снимает ограничения автоматического переключения. Ошибки: `bad_request` (сервера нет в профиле), `not_enrolled`, `vpn_start_failed` (движок не запустился с выбранным сервером — тогда он вернулся к прежнему).

### `vpn.servers`

`{"probe": true}` (`probe` необязательно) → `{"servers": [{"id", "name", "state": "up|down|unknown", "latency_ms", "checked_at", "current"}], "pinned": "vless:..."}` — серверы профиля работающего VPN (при выключенном — профиля, с которым он запустился бы: в `kvncore` — профиля устройства; в `kvntunnel` без запуска — пустой список) с итогом последней проверки: `up` — ответил (`latency_ms` — время до ответа через туннель, вместе с рукопожатием), `down` — не ответил за 5 с, `unknown` — не проверялся; `current` — с ним работает движок; `pinned` — закреплённый сервер, `""` — автоматический режим. С `probe: true` каждый сервер проверяется сейчас — короткий туннель с учётными данными устройства и пустой запрос к агенту (раздел 5, «Выбор сервера и переключение»; работающий VPN не трогается), в `kvncore` все сразу, в `kvntunnel` по одному; ответ — когда проверены все (до 5 с на сервер). Ошибки: `not_enrolled`.

### `vpn.update`

`{"profile": {...}, "direct_dns": [...], "tun_fd": 0}` → состояние VPN. Новый профиль для VPN, запущенного с профилем из запроса (расширение на Apple, когда профиль устройства или настройки раздельного туннелирования изменились): новые серверы становятся кандидатами; если текущего сервера в профиле больше нет — переход на отвечающий (иначе на первый), если изменились его настройки — перезапуск с ними (`vpn.server` с `profile`); если изменились только правила (`routing`) или DNS — перезапуск с тем же сервером в том же TUN без `vpn.server`. `direct_dns` (необязательно) — новые адреса локальных DNS-серверов (как в `vpn.start`; `[]` — системный резолвер, `["tunnel"]` — локальный неизвестен): при раздельном режиме движок перезапускается с ними (расширение macOS передаёт их после смены сети). `tun_fd` (необязательно, только VPN в режиме `tun`, иначе `bad_request`) — новый дескриптор TUN: платформа создала новый интерфейс (Android — другие списки приложений, которые меняются только новым интерфейсом), движок перезапускается на нём с тем же сервером и профилем, без `vpn.server` и `vpn.state`, счётчики продолжаются; движок читает дубликат, оба дескриптора остаются у платформы — старый она закрывает после ответа. Если движок на новом дескрипторе не запустился — `vpn_start_failed`, VPN остановлен (`vpn.state` с `failed`). Нужно хотя бы одно из полей. Закреплённый сервер, которого больше нет, снимает закрепление. В `kvncore` профиль устройства обновляется сам после каждого обновления профиля (`profile.refresh`, проверка связи), поэтому `profile` для VPN с профилем приглашения — `bad_request` (`tun_fd` и `direct_dns` принимаются). Выключенный VPN — не ошибка, ничего не меняется.

#### Связь с узлом

Пока VPN работает с профилем приглашения (`source` = `enrolled`) в `kvncore` или с любым профилем в `kvntunnel`, ядро следит, отвечает ли узел, без своего фонового трафика:

- **Признак.** Движок смотрит на TCP-соединения, которые и так открывают приложения: «ответ» — первый байт от узла, «отказ» — соединение закрылось или 5 с ждёт без единого байта. Три отказа подряд (или один после 10 с без ответов) — подозрение. Смотрятся только размеры, не адреса и не содержимое; UDP не учитывается.
- **Проверка.** При подозрении, при запуске VPN, по `vpn.check` и по таймеру ядро делает `profile.refresh` через туннель (до 10 с), а если туннель не отвечает — спрашивает статус через пользователя регистрации (до 10 с). Итог: узел отвечает — `up`; узел говорит, что доступа нет (пауза, отзыв, квота, срок), — `profile.changed` с этим состоянием и `down` (платформа выключает VPN, слежение заканчивается); не отвечает никто — `down` (в автоматическом режиме — сначала проверка других серверов, ниже «Выбор сервера и переключение»).
- **Восстановление.** Как только соединения снова получают ответы, состояние сразу `up` без проверки; иначе проверки повторяются через 5, 10, 20 с … до 5 минут (на переднем плане — не реже чем раз в 15 с).
- **Цена.** Проверка — один запрос к узлу (несколько КБ). В фоне без подозрений — раз в 15 минут; подозрение, которое проверка не подтвердила, откладывает следующую проверку по подозрению вдвое (от 5 с до 10 минут). Таймеры не будят спящее устройство.
- **В расширении** (`kvntunnel`, без ключа устройства) проверка — пустой запрос к агенту через работающий туннель: любой HTTP-ответ — `up`, иначе `down`. Потерю доступа расширение от отказа узла не отличает (туннель приостановленного устройства не пропускает ничего); доступ проверяет приложение (`profile.refresh`).

#### Выбор сервера и переключение

Движок работает с одним сервером профиля; ядро выбирает его и переходит на другой, перезапуская движок с теми же параметрами (в режиме `tun` — с тем же дескриптором: движок делает dup, платформа не участвует, TUN не пересоздаётся). На время перезапуска события `vpn.state` не приходят: для платформы и интерфейса VPN не выключался. Счётчики (`stats`) идут через переключения. После переключения следит новая проверка связи — она же проверка доступа, как при запуске (`link` снова `checking`, затем `up`).

- **Автоматический режим** (по умолчанию). При запуске — `prefer`, иначе первый сервер профиля (в `kvncore` — последний рабочий узел). Переход — только при подтверждённом `down` (проверка связи не прошла; подозрение само по себе не повод) и только на сервер, ответивший на **проверку кандидата**: короткий туннель (`ModeDial`) с учётными данными устройства и запрос к `api.kvn.invalid` с пустым телом — любой HTTP-ответ агента значит «узел достижим»; ключ устройства не нужен. Проверяются остальные серверы (в `kvncore` все сразу, побеждает первый ответивший; в `kvntunnel` по одному), до 5 с на сервер. Пока проверка кандидатов идёт, `down` не объявляется; если не ответил никто — `down`, движок остаётся на текущем сервере, а кандидаты проверяются снова при каждой следующей проверке связи (по её расписанию: 5 с … 5 мин, на переднем плане — не реже раза в 15 с).
- **Без скачков.** После автоматического переключения следующее — не раньше чем через 60 с; не больше трёх переключений за 10 минут, после этого — только по действию пользователя (`vpn.select`, новый `vpn.start`) или когда связь продержится 2 минуты. На «лучший» сервер при работающем текущем ядро не возвращается.
- **Потеря доступа** (пауза, отзыв, квота, срок) переключения не вызывает: слежение заканчивается, платформа выключает VPN по `profile.changed`.
- **Изменение профиля.** Новые серверы становятся кандидатами. Если текущего сервера в профиле больше нет (узел исключён или удалён) — переход сразу на ответивший кандидат (никто не ответил — на первый сервер профиля); изменились настройки текущего — перезапуск с ними.
- **Закреплённый сервер** (`vpn.select`, `server` в `vpn.start`) ядро само не покидает: не отвечает — `down`; интерфейс предлагает включить автоматический выбор.

### `vpn.config`

`{"without_routing": false}` → `{"profile": {...}}` — профиль движка активного подключения из проверенных записей, с правилами раздельного туннелирования (настройки устройства и правила сети); **содержит учётные данные устройства**. `without_routing` — без правил (всё через VPN); приложение macOS так его брало до шага M5.5 (`docs/M5.md`, п. 17.8), с M5.5 берёт с правилами (п. 17.9); поле оставлено для диагностики и тестов. Для Apple: приложение передаёт его расширению (Network Extension) файлом 0600 в контейнере группы приложений (не через `providerConfiguration`, который система хранит в общедоступном файле; `docs/M2.md`, п. 7.2), а расширение — в `vpn.start` своего `kvntunnel`. Ошибки: `not_enrolled`.

## 6. Расширение на Apple (`kvntunnel`)

Методы: `vpn.start`, `vpn.stop`, `vpn.state`, `vpn.check`, `vpn.monitor`, `vpn.select`, `vpn.servers`, `vpn.update`, `core.version`, `core.methods`, `operation.get`, `operation.list`, `operation.cancel` — с теми же запросами, ответами, событиями (`vpn.*`) и кодами ошибок. Профиль обязателен в `vpn.start` (`no_profile`). Слежение за связью и автоматическое переключение работают и здесь, без ключа устройства (раздел 5, «Связь с узлом» и «Выбор сервера и переключение»): проверка связи — пустой запрос к агенту через работающий туннель, кандидаты проверяются по одному. Выбор режима расширение помнит только в памяти: приложение передаёт его в `vpn.start` (`server`, а в `prefer` — последний рабочий узел) и сообщением `select`; изменившийся профиль — `vpn.update`. Замеры на macOS arm64 (программа на Swift, вызывающая `core.version`): бинарник 29,3 МБ без символов против 30,4 МБ с полным ядром, пиковый footprint 8,6 МБ против 9,1 МБ. Выигрыш небольшой (xray занимает почти всё), но в расширении нет кода админа, SSH и ключей кластера.
