# Приложение kvn (Flutter: macOS и Android)

Приложение админа и клиента (`docs/M2.md`, разделы 2, 5, 6). Вся логика кластера — в Go-ядре (`core/kvncore`, интерфейс — `docs/CORE-API.md`); приложение вызывает `call(method, json)`, слушает события и рисует результат. На Android кнопка подключения включает системный VPN (`VpnService`, `docs/M2.md`, п. 7.1). На macOS — системный VPN через расширение Network Extension (`macos/PacketTunnel`, `docs/M2.md`, п. 7.2), если сборка подписана для него (ниже, «Подпись на macOS»); иначе кнопка включает движок в **режиме прокси** (локальные SOCKS5 `127.0.0.1:10808` и HTTP `127.0.0.1:10809`), это помечено в интерфейсе как «Тестовый режим».

## Сборка

Нужны Go, Flutter 3.50+, Xcode (macOS), Android SDK с NDK 28.2 (Android). Из корня репозитория:

```sh
make app-macos     # app/build/macos/Build/Products/Release/kvn.app
make app-android   # app/build/app/outputs/flutter-apk/app-release.apk (arm64-v8a + x86_64)
make app-test      # flutter analyze + flutter test
```

Что делают цели:

1. Собирают ядро, если Go-исходники новее артефактов: `build/mobile/Kvn.xcframework` (`make apple`) и `build/mobile/kvn.aar` (`make android`). Проект macOS подключает xcframework из `build/mobile`, Gradle — AAR (путь можно переопределить: `-Pkvn.aar=...`).
2. `make app-assets` (`app/tool/node_assets.sh`) кладёт в `app/assets/node/` файлы для установки серверов: агентов `kvn-agent-linux-{amd64,arm64}.gz` (собираются из `cmd/kvn-agent`, сжатые 4,9 + 4,5 МБ) и, при `XRAY=bundle` (по умолчанию), закреплённые архивы xray для узлов (16,8 + 15,2 МБ). Архивы берутся из `$KVN_XRAY_CACHE`, иначе один раз скачиваются в `build/xray/<версия>/`; SHA-256 сверяется с `internal/version/version.go`. С `XRAY=download` архивов в приложении нет: ядро скачает их с GitHub при добавлении сервера (с ходом загрузки).
3. `flutter build`.

Пресеты раздельного туннелирования для России (`docs/M5.md`, п. 7) приложение берёт из ядра: снимки `ru-direct` и `ru-blocked` встроены в него (`core/routing/presets/data/`, в git, с датой загрузки и лицензиями источников в `NOTICE.txt`), обновляются с источников через туннель уже на устройстве. Обновить снимки в репозитории — `make presets` (нужен интернет; обычная сборка и тесты сети не требуют); он же кладёт `build/presets/ru-blocked-full.txt` и `ru-direct-ip.txt` (пресеты без снимка) для замера памяти (`TestPresetMemory` в `core/engine`).

Всё сгенерированное (`app/assets/node/*`, `app/build`, `build/`, файлы локализации `lib/l10n/app_localizations*.dart`) — в `.gitignore`. Локализация генерируется `flutter pub get` из `lib/l10n/app_{en,ru}.arb`.

### Подпись на macOS

Идентификатор приложения — `ru.fourqube.kvn.app`, расширения VPN — `ru.fourqube.kvn.app.tunnel` (`macos/Runner/Configs/Identity.xcconfig`). Team ID в репозиторий не попадает: он только в `macos/Runner/Configs/Signing.local.xcconfig` (в `.gitignore`); права (`*.entitlements`) ссылаются на него через `$(TeamIdentifierPrefix)`. Три режима (`Signing.xcconfig`):

1. **Ad-hoc** (по умолчанию, без локального файла): собирается на любом Mac без учётной записи Apple, но без системного VPN — у приложения только тестовый прокси, и интерфейс говорит, что эта сборка не подписана для VPN-модуля. Идентичность меняется с каждой сборкой, и macOS заново спрашивает доступ к элементу связки ключей.
2. **Сертификат Apple Development без профиля:** скопируйте `Signing.local.xcconfig.example` в `Signing.local.xcconfig` и впишите team ID (`security find-identity -p codesigning`, team ID — OU сертификата). Связка ключей больше не спрашивает; VPN по-прежнему нет (`KVN_SYSTEM_VPN = NO`).
3. **С системным VPN** (Network Extension, `docs/M2.md`, п. 7.2): в том же файле `CODE_SIGN_STYLE = Automatic` и `KVN_SYSTEM_VPN = YES`. Оба таргета подписываются правами `packet-tunnel-provider` и App Group `<team>.ru.fourqube.kvn.app` (`*-VPN.entitlements`), для этого нужны профили разработки. Их создаёт автоматическая подпись при первой сборке с `-allowProvisioningUpdates`, а профиль разработки macOS включает устройство — этот Mac должен быть зарегистрирован в команде. На новой машине (один раз): Xcode → Settings → Accounts — войти в учётную запись команды; затем `tool/macos_vpn_check.sh build --register-device` (разрешает Xcode зарегистрировать Mac, `-allowProvisioningDeviceRegistration`, и создать идентификаторы приложений и профили). Дальше `flutter build macos` и `flutter run` находят профили сами.

## Запуск

```sh
cd app
flutter run -d macos
flutter run -d emulator-5554     # или устройство Android
```

Перед первым запуском выполните `make app-assets` (без него собирается, но «Добавить сервер» сообщит, что в сборке нет файлов для сервера).

## Устройство

```
app/
  lib/
    core/        мост к ядру: transport.dart (каналы), kvn_core.dart (конверт, ошибки, события, операции),
                 errors.dart (коды ошибок), models.dart (типы ответов)
    state/       AppController (ChangeNotifier) и AppScope (InheritedNotifier)
    ui/          экраны: welcome, accept_invite, connection, create_cluster, add_server, servers,
                 clients, client_detail, new_device, settings, recover; connect_self («Подключить это
                 устройство» без приглашения, issue #16); connections («Сети»: все сети устройства с ролями —
                 подключение, главное устройство, совладелец, помощник; переключение подключения и
                 управляемой сети, удаление, добавление, создание, вступление, issue #17); networks
                 (переключатель управляемой сети в заголовках, страница незаконченной сети, issue #17); второе устройство админа (docs/ADMINS.md, п. 8):
                 admins (список, приглашения, переименование), admin_pair (приглашение kvn://a/, ответ
                 kvn://r/, подтверждение с отпечатком), admin_join (вступление и ожидание), admin_revoke
                 (отзыв с планом), takeover («стать главным»), admin_common (ссылки, отпечаток, роли,
                 потерянная роль, заметки о перезаписи); routing («Что идёт через VPN» у подключения,
                 docs/M5.md, п. 11: режим, «Готовые наборы» (пресеты для России, источники и лицензии),
                 «Мои сайты», «Списки по ссылке» (добавить, «загружается», ошибка, «давно не обновлялся»),
                 «Обновить списки», импорт списка из файла с предпросмотром, экспорт, «Проверить сайт»
                 с названием решившего набора или списка; строка на экране подключения; правила сети
                 (шаг M5.4): режим «Как задано в сети» — только когда у сети есть правила — и раздел
                 «Правила сети» со списками «от сети» только для чтения; на macOS пока
                 не показывается — шаг M5.5); network_rules («Настройки → Правила для всех устройств»,
                 админ, docs/M5.md, пп. 4 и 11: режим для устройств, готовые наборы, сайты и адреса,
                 списки по ссылке, «Сохранено на N из M серверов», серверы, которые правила сети
                 устройствам не отдают; работает и на macOS); apps («Приложения», только Android, docs/M5.md, п. 10.1: режим для всего
                 телефона, список с поиском и значками, «Применить» с предупреждением о переподключении,
                 «Блокировать соединения без VPN»); theme (палитра и тема), common, format, messages
    l10n/        app_en.arb, app_ru.arb
    platform.dart  каналы kvn/platform (информация, файлы — до 64 КиБ, списки до 8 МиБ по запросу,
                   QR, «Поделиться», ссылки kvn://, приложения с значком на рабочем столе и их значки)
                   и kvn/vpn (системный VPN: подключить, отключить, почему выключился сам,
                   «Блокировать соединения без VPN»)
  android/app/src/main/kotlin/ru/fourqube/kvn/app/
    CoreBridge.kt    каналы kvn/core и kvn/core/events; ядро — одно на процесс (и для VPN)
    KvnVpnService.kt системный VPN: TUN → движок (DNS-сервер TUN 172.19.0.2, tun_dns), выбор
                     приложений (routing.apps_get при каждой сборке TUN; при изменении — новый TUN
                     и vpn.update с tun_fd), уведомление (в том числе о раздельном режиме), связь и
                     доступ (vpn.link), always-on, восстановление после смерти процесса
    VpnWatch.kt      процесс-сторож :watch: поднимает VPN, если процесс приложения умер с туннелем
    VpnBridge.kt     канал kvn/vpn: разрешение VPN (системное окно), запуск и остановка сервиса
    StorageKey.kt    ключ хранилища, обёрнутый ключом Android Keystore
    AppLocale.kt     язык приложения для текстов Android (уведомления, канал, сканер QR)
    NodeAssets.kt    распаковка агентов и xray из APK по первому требованию
    PlatformBridge.kt  файлы, QR (камера и картинка, ZXing), «Поделиться», сохранение, ссылки,
                       приложения для выбора (`<queries>` MAIN/LAUNCHER в манифесте, без
                       QUERY_ALL_PACKAGES) и их значки (PNG по одному, вне главного потока, с кэшем)
    ScanActivity.kt  экран сканера ZXing с отступами под системные панели (edge-to-edge)
  macos/Runner/
    CoreBridge.swift  каналы ядра; агенты и xray читаются прямо из бандла
    StorageKey.swift  ключ хранилища в связке ключей (generic password приложения)
    PlatformBridge.swift  файлы, QR из картинки (CoreImage), «Поделиться», сохранение, ссылки;
                      язык меню (AppLanguage, MenuLanguage)
    VpnBridge.swift   канал kvn/vpn: конфигурация VPN (NETunnelProviderManager), состояние,
                      счётчики от расширения, проверка доступа и маршрутов
    Configs/          Identity (идентификаторы), AppInfo, Signing (+ Signing.local, не в git)
  macos/PacketTunnel/ расширение Network Extension: utun → движок (KvnTunnel.xcframework)
  macos/Shared/       TunnelShared.swift: группа приложений и файл профиля для расширения
  integration_test/  сквозные сценарии против настоящего узла (Docker)
  test/              модульные тесты клиента ядра и виджет-тесты с поддельным ядром; insets_test —
                     ничего не лежит под системными панелями и вырезом (Android 15 рисует edge-to-edge)
  assets/icon/       исходники значка (SVG) и выбранный вариант (DESIGN)
  tool/              node_assets.sh (файлы серверов), it_node.sh (узел или кластер в Docker для проверок),
                     macos_shared_test.sh (проверки общего кода приложения и расширения macOS, без Xcode),
                     macos_vpn_check.sh (проверка системного VPN на macOS),
                     icon/make_icons.swift (значки из assets/icon)
```

Имя приложения («kvn», рабочее) задаётся на платформе: `android/app/src/main/res/values/strings.xml` и `KVN_APP_NAME` в `macos/Runner/Configs/Identity.xcconfig`; интерфейс берёт его у платформы.

### Значок

Значок — знак на холсте адаптивного значка Android (108×108, только `<path>`) в `assets/icon/<вариант>.svg`: `shield` (щит с проходом-туннелем, выбран) и `k` (буква k из узла и двух маршрутов). Выбранный вариант записан в `assets/icon/DESIGN`. Все растры и векторы делает `tool/icon/make_icons.swift` (нужен только macOS: SVG рисует AppKit, ничего не скачивается), из `app/`:

```sh
swift tool/icon/make_icons.swift                      # вариант из assets/icon/DESIGN
swift tool/icon/make_icons.swift k                    # другой вариант (и поправить DESIGN)
swift tool/icon/make_icons.swift --previews /tmp/icon # и образцы: 512 px, полоса 48/72/96 px на светлом и тёмном
```

Что получается: на Android — адаптивный значок (`mipmap-anydpi-v26`: фон `@color/ic_launcher_background` = основной синий палитры, передний слой и монохромный слой для тематических значков Android 13+, круглый вариант), PNG для API 24–25 во всех плотностях, значок уведомлений `ic_stat_kvn` (белый силуэт) и значок заставки `splash_icon`; на macOS — `AppIcon.appiconset` (16–1024 px: скруглённый квадрат с полями и тенью, как значки macOS). Сгенерированные файлы помечены «do not edit» и лежат в git. Заставка Android — фон экрана приложения (`@color/launch_background`, светлый и тёмный, как `KvnPalette.background`) со значком в середине: до Android 12 — `drawable/launch_background.xml`, с 12 — системная заставка (`values-v31`, `values-night-v31`).

### Язык текстов платформы

Язык из «Настройки → Язык» (в том числе «Как в системе») действует и на тексты, которые рисует не Flutter. Интерфейс сообщает его платформе при запуске и при смене (`kvn/platform`: `setAppLanguage`, `appLanguage`).

- **Android** (`AppLocale.kt`): уведомления VPN (в том числе «почему выключился» и уведомления сервиса, запущенного без интерфейса — Always-on, восстановление после смерти процесса), имя канала уведомлений и экран сканера QR. На Android 13+ это системный язык приложения (`LocaleManager`): система хранит выбор, применяет его ко всем контекстам приложения и показывает в «Настройки → Приложения → kvn → Язык» (`res/xml/locales_config.xml`); если язык сменили там, интерфейс принимает его. До Android 13 — своя настройка в `SharedPreferences` и тексты через контекст с этой локалью (`createConfigurationContext`). Уведомление работающего VPN и имя канала обновляются сразу.
- **macOS** (`PlatformBridge.swift`): главное меню (заголовки из `MainMenu.xib` переводятся на лету, вместо `APP_NAME` — имя приложения) и, со следующего запуска, то, что добавляет AppKit (через `AppleLanguages` приложения; `CFBundleLocalizations` в `Info.plist` объявляет en и ru).

## Тесты

```sh
cd app
flutter analyze
flutter test                     # модульные и виджет-тесты (поддельное ядро)
```

Внешний вид задаёт `lib/ui/theme.dart`: палитра (`KvnPalette`, светлая и тёмная; виджеты берут цвета из неё через `KvnTokens`), шрифты и стили компонентов. `theme_test` проверяет контраст цветов палитры (WCAG AA). Снимки основных экранов, в том числе подключения без связи с сервером и во время проверки связи (светлая и тёмная тема, телефон 390×844 @2x, русский язык), и сводный лист:

```sh
cd app
flutter test test/theme_screens_test.dart --dart-define=KVN_SCREENSHOTS=/tmp/kvn-screens
```

Без `KVN_SCREENSHOTS` этот файл пропускается. Шрифты (Roboto, значки Material) берутся из Flutter SDK; стрелки — из системного шрифта macOS, если он есть.

Сквозная проверка с настоящим ядром и узлом в Docker (как интеграционные тесты Go; нужен Docker и интернет):

```sh
cd app
eval "$(tool/it_node.sh start)"          # узел: SSH и порт VPN на 127.0.0.1
KVN_IT_OUT=/tmp/kvn-it flutter drive -d macos --driver test_driver/integration_test.dart \
  --target integration_test/admin_flow_test.dart \
  --dart-define=KVN_IT_SSH_PORT=$KVN_IT_SSH_PORT --dart-define=KVN_IT_VLESS_PORT=$KVN_IT_VLESS_PORT \
  --dart-define=KVN_IT_PASSWORD=$KVN_IT_PASSWORD
# Android: тот же узел через adb reverse; приглашение — из values.json прогона на macOS
adb reverse tcp:$KVN_IT_VLESS_PORT tcp:$KVN_IT_VLESS_PORT
KVN_IT_OUT=/tmp/kvn-it-android flutter drive -d emulator-5554 --driver test_driver/integration_test.dart \
  --target integration_test/invite_flow_test.dart --dart-define=KVN_IT_INVITE='kvn://i/...'
tool/it_node.sh stop $KVN_IT_CONTAINER
```

Интеграционные тесты включают тестовый прокси на всех платформах, в том числе на Android (приложение исключено из своего VPN, и запросы из теста туннель бы не показали) и на macOS (системному VPN нужны подписанная сборка и согласие человека).

Системный VPN на Android проверяется снаружи приложения (так сделана проверка M2.5, `docs/M2.md`, п. 7.1): узел из `tool/it_node.sh`, админ — CLI `kvn` из временного каталога (`KVN_HOME` тоже временный), приглашение — `kvn device add ИМЯ --invite`, открыть его на эмуляторе — `adb shell am start -a android.intent.action.VIEW -d 'kvn://i/...' ru.fourqube.kvn.app`, кнопки (в том числе системное окно VPN) нажимаются через `uiautomator dump` и `adb shell input tap`. Трафик — из оболочки эмулятора (`toybox nc`; оболочку VPN покрывает, приложение — нет); доказательство — рост счётчика устройства в `kvn usage` на объём загрузки (узел обновляет его раз в 10 с) и загрузка при выключенных Wi‑Fi и мобильной сети (`svc wifi disable; svc data disable`), когда единственный путь — `adb reverse` к узлу. Для проверок со сменой сети узлу нужен адрес, доступный по сети эмулятора: `kvn server add ... --address 10.0.2.2` (повторный запуск сохраняет состояние сервера).

Пресеты и списки по ссылке (`docs/M5.md`, п. 17.6) качаются через туннель, то есть с узла. Узел из `tool/it_node.sh` не достаёт GitHub (имена GitHub в контейнере ведут на `127.0.0.1`), поэтому на нём обновление пресетов с `raw.githubusercontent.com` (`ru-direct`, `ru-direct-ip`, часть `ru-blocked`, `ru-blocked-full`; запасной адрес `ru-direct*` — релиз GitHub, тоже закрыт) не проходит — остаётся снимок, у пресета «не обновился»; antifilter и свои ссылки качаются. Проверить удачное обновление пресетов можно только через узел с выходом в интернет без этой блокировки. Загрузку через туннель с источника, до которого доходит только узел, проверяет `TestIntegrationCoreListDownload` (`core/kvncore`, Docker).

Правила сети (шаг M5.4, `docs/M5.md`, п. 4) на эмуляторе — узел из `tool/it_node.sh` (агент этой сборки), админ — CLI `kvn` из временного каталога или это же приложение («Настройки → Правила для всех устройств»), устройство подключено по приглашению:

Цель A — любой публичный сайт, цель B — другой публичный сайт (например, `ya.ru`; имена и сети особого назначения — `.local`, `.test`, `example.com`, частные и документационные сети — в правила сети не принимаются, устройства их всё равно не применяют).

1. Админ: `kvn routing mode except` и `kvn routing add Работа --action direct --entry ya.ru` (полная сборка `bin/kvn`; или то же на экране админа). Ожидается: `delivered to 1 of 1 servers`; на экране админа — «Сохранено на 1 из 1 сервера», строки о серверах без поддержки нет (`kvn routing show` её тоже не печатает).
2. Телефон: обновить профиль (проверка связи или перезапуск приложения). На «Что идёт через VPN» появляется четвёртый режим «Как задано в сети» — он выбран, если режим на устройстве раньше не меняли (по умолчанию M5.1), с подписью «Сейчас: «Всё, кроме выбранного»»; раздел «Правила сети» показывает «Работа» с пометкой «от сети» и записями; строка на экране подключения — «Всё, кроме выбранного», статус при включённом VPN — «часть трафика напрямую». «Проверить сайт» для цели B — «пойдёт напрямую», «По имени: список сети «Работа»».
3. VPN включён: загрузка цели B из оболочки эмулятора идёт мимо узла (счётчик устройства в `kvn usage` не растёт на её объём), цели A — через узел; правила сменились без выключения VPN (экран не мигает «выключен»).
4. Выбрать «Всё через VPN»: в разделе сети — «Сейчас не действуют», цель B идёт через узел (счётчик растёт). Вернуть «Как задано в сети».
5. `kvn routing clear`, обновить профиль: режим «Как задано в сети» и раздел сети пропадают, всё идёт через VPN.

Сервер со старым агентом (до M5.4) хранит и пересылает запись, но устройствам её не отдаёт: на экране сервера — «Устройства не получают правила сети через этот сервер — обновите его», на экране правил админа — то же списком серверов.

Переключение серверов (`docs/M3.md`, п. 6 и 10) — с кластером: `tool/it_node.sh start --nodes 2` (контейнеры в своей сети Docker; переменные с суффиксами `_1`, `_2`), оба сервера добавляются с `--address 10.0.2.2` (эмулятор видит `127.0.0.1` этого Mac как `10.0.2.2`), затем `tool/it_node.sh wire 10.0.2.2 $KVN_IT_CONTAINER_1 $KVN_IT_CONTAINER_2` — внутри каждого контейнера `10.0.2.2:<порт VPN соседа>` ведёт к соседу (DNAT), так узлы обмениваются записями по адресам из своих записей `node`; после `docker start` остановленного узла — `wire` снова. Остановка контейнера текущего узла (`docker stop`) — экран показывает переключение, счётчик другого узла в `kvn usage` растёт на объём загрузки; `tool/it_node.sh stop` удаляет контейнеры, образы и сеть.

`admin_flow_test` проходит весь путь админа (сеть → сервер с шагами → человек → устройства → приглашение → приём приглашения в том же приложении → прокси с настоящим трафиком → пауза и её причина у клиента → состояние сервера → настройки → диагностика без секретов) и сохраняет снимки экрана в `$KVN_IT_OUT`. Тесты работают в отдельном каталоге данных (`kvn-it-*`, только в отладочных сборках) и удаляют его в конце; настоящие данные приложения не трогаются. Узел после `server.add` закрывает вход по паролю, поэтому для каждого прогона нужен новый контейнер.

Системный VPN на macOS проверяется так же снаружи — `tool/macos_vpn_check.sh` (нужны Docker, интернет, подпись с системным VPN):

```sh
cd app
tool/macos_vpn_check.sh build      # подписанная отладочная сборка с расширением; --register-device в первый раз
tool/macos_vpn_check.sh prepare    # узел, цель загрузки за узлом, приглашение; запускает приложение (--lan: узел по адресу в LAN)
# руками: принять приглашение, «Подключить», в системном окне — «Разрешить»
tool/macos_vpn_check.sh verify     # проверки PASS/FAIL, доказательства в build/vpn-check/evidence
tool/macos_vpn_check.sh cleanup
```

Узел работает на этом же Mac, поэтому его выход в интернет шёл бы через полный туннель обратно в туннель (петля). Поэтому цель загрузки — контейнер в сети Docker (`192.0.0.130`), до которого доходит только узел: загрузка проходит только через туннель, и счётчик устройства на узле растёт на её объём. DoH-серверы движка (1.1.1.1, 8.8.8.8) по той же причине исключаются из туннеля аргументом запуска `-KvnTestExcludedRoutes`, который понимают только отладочные сборки; `-KvnDataDir it-vpncheck` (тоже только отладка) держит данные проверки отдельно от настоящих. Другой VPN с более узкими маршрутами (например, AmneziaVPN ставит `0/1` и `128.0/1`) перехватывает трафик в обход kvn — приложение предупреждает об этом, а для проверки его нужно выключить.
