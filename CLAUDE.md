# kvn

Self-hosted VPN: агент на VPS, общее ядро на Go, приложение на Flutter.
Архитектура, этапы и открытые вопросы — в `docs/ARCHITECTURE.md`.

## Процесс работы

- **Реализацию пишет Opus.** Код делегируется субагенту с моделью opus.
- **Ревью — через Codex или Fable.** Opus не ревьюит собственный код.

## Команды

- Тесты: `go test ./...`
- Проверка: `make check` (`go vet` с тегом `integration` и без, `gofmt -l`)
- Сборка: `make build` — `bin/kvn` и `bin/kvn-agent-linux-{amd64,arm64}` (CLI ищет агенты рядом с собой)
- Тесты с настоящим xray: `KVN_XRAY_BIN=/path/to/xray go test ./internal/xray/`
- Интеграционный тест (Docker, интернет, несколько минут): `make integration`

## Договорённости

- Общение и документация — на русском; код, идентификаторы и комментарии в коде — на английском.
- Текущий этап — M1: kvn-agent и установка по SSH, один узел, VLESS + Reality, управление из CLI.
