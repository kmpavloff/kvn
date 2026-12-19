# kvn

Self-hosted VPN: агент на VPS, общее ядро на Go, приложение на Flutter.
Архитектура, этапы и открытые вопросы — в `docs/ARCHITECTURE.md`.

## Процесс работы

- **Реализацию пишет Opus.** Код делегируется субагенту с моделью opus.
- **Ревью — через Codex или Fable.** Opus не ревьюит собственный код.

## Команды

- Тесты: `go test ./...`
- Проверка: `make check` (`go vet` с тегом `integration` и без, `gofmt -l`)
- Сборка: `make build` — `bin/kvn` (из `core/cmd/kvn`: с каналом админа внутри VLESS; `cmd/kvn` корневого модуля — тот же CLI только по SSH, для тестов) и `bin/kvn-agent-linux-{amd64,arm64}` (CLI ищет агенты рядом с собой)
- Тесты с настоящим xray: `KVN_XRAY_BIN=/path/to/xray go test ./internal/xray/`
- Интеграционный тест (Docker, интернет): `make integration` — образ «VPS» с заранее установленными пакетами установщика (`provision.Packages`), повторные прогоны берут слои из кэша Docker; `make integration-clean` (`KVN_IT_CLEAN=1`) — голый образ, установщик ставит пакеты и делает `apt-get upgrade` сам (долго). Архивы xray — из `KVN_XRAY_CACHE`, если задан; GitHub в контейнерах заблокирован.
- Сборки ядра для приложения: `make android` (`build/mobile/kvn.aar`) и `make apple` (`build/mobile/Kvn.xcframework`, `KvnTunnel.xcframework` для Network Extension); `make mobile` — обе. Каталог `build/` не в git. Интерфейс ядра (методы, события, коды ошибок) — `docs/CORE-API.md`.
- Релиз и сайт с дистрибутивами (`site/README.md`): версия — файл `VERSION`; `make release` (`tool/release.sh`: чистое дерево, `app/android/key.properties` и `KVN_ANDROID_KEYSTORE_PASSWORD`) — `build/release/<версия>/`; `make site` — `build/site` из всех `build/release/*`; `make site-image` / `site-push` (`SITE_IMAGE=<registry>/kvn-site`); манифесты — `site/k8s` (kustomize, свой overlay в `overlays/local`, не в git).
- Приложение (`app/`, Flutter, macOS и Android): `make app-macos`, `make app-android` (собирают ядро, если Go-исходники новее, и кладут в ассеты агентов и, при `XRAY=bundle` по умолчанию, архивы xray для узлов), `make app-test` (`flutter analyze` и `flutter test`). Сквозные проверки приложения с узлом в Docker (`app/tool/it_node.sh`, `flutter drive`) — `app/README.md`.

## Договорённости

- Общение и документация — на русском; код, идентификаторы и комментарии в коде — на английском.
- M1–M3 завершены (M3, несколько серверов, — `docs/M3.md`; M2, приложение, — `docs/M2.md`); сейчас — M5, раздельное туннелирование (`docs/M5.md`), затем M4 (`docs/ARCHITECTURE.md` п. 12).
- Клиентское ядро — отдельный модуль Go в `core/` (xray-core как библиотека); его тесты: `cd core && go test ./...`. Логика админа — `internal/adminops` (CLI и ядро приложения — оболочки над ней).
