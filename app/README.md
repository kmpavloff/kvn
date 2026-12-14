# Приложение kvn (Flutter: macOS и Android)

Приложение админа и клиента (`docs/M2.md`, разделы 2, 5, 6). Вся логика кластера — в Go-ядре (`core/kvncore`, интерфейс — `docs/CORE-API.md`); приложение вызывает `call(method, json)`, слушает события и рисует результат. На Android кнопка подключения включает системный VPN (`VpnService`, `docs/M2.md`, п. 7.1). На macOS VPN-модуля (Network Extension) пока нет: кнопка включает движок в **режиме прокси** (локальные SOCKS5 `127.0.0.1:10808` и HTTP `127.0.0.1:10809`), это помечено в интерфейсе как «Тестовый режим».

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

Всё сгенерированное (`app/assets/node/*`, `app/build`, `build/`, файлы локализации `lib/l10n/app_localizations*.dart`) — в `.gitignore`. Локализация генерируется `flutter pub get` из `lib/l10n/app_{en,ru}.arb`.

### Подпись на macOS

По умолчанию — ad-hoc («Sign to Run Locally»): собирается на любом Mac, но идентичность приложения меняется с каждой сборкой, и macOS заново спрашивает доступ к элементу связки ключей. С сертификатом Apple Development скопируйте `macos/Runner/Configs/Signing.local.xcconfig.example` в `Signing.local.xcconfig` (в `.gitignore`) и впишите team ID. Профиль не нужен: у приложения только права песочницы (сеть — клиент и сервер, выбранные пользователем файлы).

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
                 clients, client_detail, new_device, settings; common, format, messages
    l10n/        app_en.arb, app_ru.arb
    platform.dart  каналы kvn/platform (информация, файлы, QR, «Поделиться», ссылки kvn://)
                   и kvn/vpn (системный VPN: подключить, отключить, почему выключился сам)
  android/app/src/main/kotlin/dev/kvn/app/
    CoreBridge.kt    каналы kvn/core и kvn/core/events; ядро — одно на процесс (и для VPN)
    KvnVpnService.kt системный VPN: TUN → движок, уведомление, проверка доступа, always-on
    VpnBridge.kt     канал kvn/vpn: разрешение VPN (системное окно), запуск и остановка сервиса
    StorageKey.kt    ключ хранилища, обёрнутый ключом Android Keystore
    NodeAssets.kt    распаковка агентов и xray из APK по первому требованию
    PlatformBridge.kt  файлы, QR (камера и картинка, ZXing), «Поделиться», сохранение, ссылки
  macos/Runner/
    CoreBridge.swift  каналы ядра; агенты и xray читаются прямо из бандла
    StorageKey.swift  ключ хранилища в связке ключей (generic password приложения)
    PlatformBridge.swift  файлы, QR из картинки (CoreImage), «Поделиться», сохранение, ссылки
  integration_test/  сквозные сценарии против настоящего узла (Docker)
  test/              модульные тесты клиента ядра и виджет-тесты с поддельным ядром
  tool/              node_assets.sh (файлы серверов), it_node.sh (узел в Docker для проверок)
```

Имя приложения («kvn», рабочее) задаётся на платформе: `android/app/src/main/res/values/strings.xml` и `PRODUCT_NAME` в `macos/Runner/Configs/AppInfo.xcconfig`; интерфейс берёт его у платформы.

## Тесты

```sh
cd app
flutter analyze
flutter test                     # модульные и виджет-тесты (поддельное ядро)
```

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

Интеграционные тесты включают тестовый прокси на всех платформах, в том числе на Android: приложение исключено из своего VPN, и запросы из теста туннель бы не показали.

Системный VPN на Android проверяется снаружи приложения (так сделана проверка M2.5, `docs/M2.md`, п. 7.1): узел из `tool/it_node.sh`, админ — CLI `kvn` из временного каталога (`KVN_HOME` тоже временный), приглашение — `kvn device add ИМЯ --invite`, открыть его на эмуляторе — `adb shell am start -a android.intent.action.VIEW -d 'kvn://i/...' dev.kvn.app`, кнопки (в том числе системное окно VPN) нажимаются через `uiautomator dump` и `adb shell input tap`. Трафик — из оболочки эмулятора (`toybox nc`; оболочку VPN покрывает, приложение — нет); доказательство — рост счётчика устройства в `kvn usage` на объём загрузки (узел обновляет его раз в 10 с) и загрузка при выключенных Wi‑Fi и мобильной сети (`svc wifi disable; svc data disable`), когда единственный путь — `adb reverse` к узлу. Для проверок со сменой сети узлу нужен адрес, доступный по сети эмулятора: `kvn server add ... --address 10.0.2.2` (повторный запуск сохраняет состояние сервера).

`admin_flow_test` проходит весь путь админа (сеть → сервер с шагами → человек → устройства → приглашение → приём приглашения в том же приложении → прокси с настоящим трафиком → пауза и её причина у клиента → состояние сервера → настройки → диагностика без секретов) и сохраняет снимки экрана в `$KVN_IT_OUT`. Тесты работают в отдельном каталоге данных (`kvn-it-*`, только в отладочных сборках) и удаляют его в конце; настоящие данные приложения не трогаются. Узел после `server.add` закрывает вход по паролю, поэтому для каждого прогона нужен новый контейнер.
