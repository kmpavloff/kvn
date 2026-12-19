# Релизы и сайт с дистрибутивами (kvn.4qube.ru)

Issue #15. Сайт — одна статическая страница (русская, `/en/` — английская) с файлами всех версий. Файлы лежат на самом сайте, в кластере, а не в релизах GitHub. Здесь — как сделать релиз, собрать сайт и образ, развернуть, откатить и добавить платформу.

```
VERSION                      версия следующего/текущего релиза (одна строка, MAJOR.MINOR.PATCH)
tool/release.sh              сборка релиза → build/release/<версия>/  (make release)
tool/release/                Go-половина скрипта: архивы, release.json, SHA256SUMS
internal/release/            формат каталога релиза (общий для скрипта и генератора)
site/                        генератор сайта (go run ./site), шаблоны, стили, конфигурация nginx
site/k8s/                    манифесты (kustomize): base, components (cert-manager, pvc), overlays/example
```

## Версия

Источник один — файл `VERSION` в корне. `make` собирает всё с версией `$(cat VERSION)-dev`, `tool/release.sh` — с версией из файла как есть:

- Go: `-X kvn/internal/version.Version=<версия>` (CLI, агенты, ядро приложения; видно в `kvn version`, в «Настройки → Версии → Ядро» и в состоянии сервера);
- Flutter: `--build-name=<версия> --build-number=<код>` (через `FLUTTER_ARGS` в Makefile; «Настройки → Версии → Приложение»);
- Android `versionCode` = MAJOR·1 000 000 + MINOR·1 000 + PATCH (0.1.0 → 1000); Flutter для APK по ABI прибавляет ABI·1000 (arm64-v8a — 2, x86_64 — 4), то есть у 0.1.0 arm64 — 3000. Код растёт с версией, поэтому версия релиза — только `MAJOR.MINOR.PATCH` без суффиксов, MINOR и PATCH меньше 1000.

Порядок: поднять `VERSION` → коммит → `make release` → проверить → тег `v<версия>` и push делает человек (скрипт не коммитит, не ставит тегов и ничего не публикует). После релиза можно сразу поднять `VERSION` до следующей версии, чтобы сборки из дерева были `<следующая>-dev`. Значение по умолчанию в `internal/version/version.go` (`0.1.0-dev`) — только для сборок без `-ldflags` (`go run`, тесты).

## Подпись Android

Релизные APK подписываются ключом релиза, если есть `app/android/key.properties` (в `.gitignore`):

```properties
storeFile=/абсолютный/путь/вне/репозитория/kvn-release.jks
keyAlias=kvn
```

Пароль в файле не хранится: он берётся из переменной окружения `KVN_ANDROID_KEYSTORE_PASSWORD` (один и тот же для хранилища и ключа — так у PKCS12). Без файла релизные сборки подписываются отладочным ключом, как раньше (сборки для разработки работают у всех). С файлом, но без пароля сборка релиза останавливается (`validateSigningRelease`), а не подписывает отладочным ключом.

Ключ создаёт владелец (один раз; например, `keytool -genkeypair -keystore kvn-release.jks -storetype PKCS12 -alias kvn -keyalg EC -groupname secp256r1 -validity 10000`) и хранит с резервной копией: **без ключа выпустить обновление нельзя** — Android ставит обновление только с той же подписью, иначе — удалить приложение и потерять его данные. После первого релиза отпечаток сертификата стоит закрепить в git: записать SHA-256 из `tool/release.sh check-apk build/release/<версия>/kvn-<версия>-android-arm64.apk` в `app/android/release-signer.sha256` (отпечаток не секрет). Тогда скрипт откажется публиковать APK с любым другим сертификатом.

## Сделать релиз

```sh
export KVN_ANDROID_KEYSTORE_PASSWORD=...   # не попадает в вывод скрипта
make release                               # = tool/release.sh; или tool/release.sh 0.1.0 (сверяется с VERSION)
```

Что нужно: чистое дерево (`git status` пуст), Go, Flutter, Android SDK с NDK (`ANDROID_HOME`, как в Makefile), `key.properties`, архивы xray для APK (`KVN_XRAY_CACHE` или загрузка с GitHub в `build/xray/`, как у `make app-android`). Результат — `build/release/<версия>/`:

| Файл | Что внутри |
|---|---|
| `kvn-<v>-android-arm64.apk`, `kvn-<v>-android-x86_64.apk` | приложение (`--split-per-abi`, xray для серверов в комплекте, `XRAY=bundle`) |
| `kvn-<v>-cli-macos-{arm64,amd64}.tar.gz`, `kvn-<v>-cli-linux-{amd64,arm64}.tar.gz` | каталог `kvn-<v>-cli-<os>-<arch>/`: `kvn`, `kvn-agent-linux-amd64`, `kvn-agent-linux-arm64`, `README.txt` |
| `kvn-<v>-cli-windows-amd64.zip` | то же с `kvn.exe` (собирается, на Windows не проверялся) |
| `SHA256SUMS` | формат `sha256sum`/`shasum -a 256` |
| `release.json` | манифест (ниже) |

Проверки скрипта: каждый APK — один подписант, не `CN=Android Debug`, оба APK одним сертификатом, при закреплённом отпечатке — он; `aapt2 dump badging` — пакет `ru.fourqube.kvn.app`, `versionName` = версия, `versionCode` = код + ABI·1000. Существующий `build/release/<версия>` не перезаписывается (опубликованная версия не пересобирается). Каталог собирается в `build/release/.<версия>.partial` и появляется только целиком.

**CLI и xray.** Агенты кладутся рядом с `kvn` в каждый архив (CLI ищет их рядом с собой). Архивы xray для узлов в архив CLI не входят: CLI сам скачивает закреплённую версию с GitHub при добавлении первого сервера и сверяет SHA-256, а при недоступном GitHub берёт их из `KVN_XRAY_CACHE` (об этом — `README.txt` в архиве). В APK они есть (`XRAY=bundle`), как и раньше.

**Воспроизводимость.** Go — `-trimpath -buildid=`, `CGO_ENABLED=0`; архивы — фиксированный порядок, владелец 0:0, время записей = время коммита, gzip без имени и времени. Два прогона с одним коммитом и одной версией Go дают те же `SHA256SUMS` для архивов CLI (проверено). APK побайтно не воспроизводятся (Gradle и подпись).

**Проверка скрипта без ключа.** `tool/release.sh --skip-android --allow-dirty` собирает только CLI и помечает релиз `"draft": true`; генератор такой релиз не принимает без `-allow-draft`. Не забудьте удалить этот каталог: иначе настоящий релиз той же версии откажется собираться.

### release.json (схема 1)

```json
{
  "schema": 1,
  "version": "0.1.0",
  "date": "2026-12-19",
  "commit": "<40 hex>",
  "files": [
    {
      "name": "kvn-0.1.0-android-arm64.apk",
      "platform": "android",
      "arch": "arm64",
      "kind": "app",
      "size": 63530377,
      "sha256": "<64 hex>",
      "signer_sha256": "<64 hex>"
    }
  ]
}
```

- `platform`: `android` | `macos` | `windows` | `ios` | `linux`; `arch`: `arm64` | `amd64` | `x86_64` | `universal` (Go-имена для CLI, имена ABI для Android); `kind`: `app` | `cli`. Имя файла однозначно задаёт их: `kvn-<версия>-[cli-]<platform>-<arch>.<apk|tar.gz|zip|dmg|msi|exe>`.
- `signer_sha256` — SHA-256 сертификата подписи (только у APK); `draft: true` — только у проверочных сборок.
- Новые необязательные поля можно добавлять, не меняя `schema`; меняющее смысл изменение — `schema: 2`.

### releases.json — список версий на сайте

`https://kvn.4qube.ru/releases.json` — всегда по этому адресу, кэш «каждый раз проверять»:

```json
{
  "schema": 1,
  "latest": "0.1.0",
  "releases": [
    {
      "version": "0.1.0", "date": "2026-12-19", "commit": "…",
      "manifest": "releases/0.1.0/release.json",
      "sums": "releases/0.1.0/SHA256SUMS",
      "files": [ { "name": "…", "platform": "android", "arch": "arm64", "kind": "app",
                   "size": 1, "sha256": "…", "signer_sha256": "…",
                   "url": "releases/0.1.0/kvn-0.1.0-android-arm64.apk" } ]
    }
  ]
}
```

Версии — от новой к старой, `latest` — самая новая; `url` — относительно `releases.json`. Задуманная проверка обновлений в приложении (пока не сделана): скачать `releases.json`, взять `latest`, найти файл своей `platform`/`arch`/`kind`, сравнить версию со своей, скачать по `url`, сверить `size` и `sha256`, а для APK — что `signer_sha256` совпадает с подписью установленного приложения.

## Сайт

```sh
make site                    # go run ./site -out build/site build/release/<все версии>
```

Генератор (Go, `html/template`, без внешних зависимостей) проверяет каждый каталог релиза (`release.json`, `SHA256SUMS`, размеры и SHA-256 файлов, лишних файлов нет) и пишет:

```
build/site/www/          index.html (ru), en/index.html, 404.html, releases.json,
                         assets/ (style.<hash>.css, platform.<hash>.js, значок из app/assets/icon)
build/site/releases/     <версия>/ — файлы как есть (жёсткие ссылки на build/release)
build/site/Dockerfile    nginx; слой на каждую версию, от старой к новой; страница — последним слоем
build/site/nginx.conf, security-headers.conf
```

Страница: что такое kvn (два предложения), большая кнопка «Скачать для Android» сразу под заголовком (на телефоне — первое, что видно), карточки Android, macOS, Windows, iOS, командная строка с состоянием «Доступно»/«В работе», размеры, SHA-256, как установить, как проверить файл, отпечаток подписи APK, «Что важно знать», предыдущие версии, ссылка на исходники. Светлая и тёмная тема по `prefers-color-scheme`, системные шрифты, без внешних запросов, без cookie. Скрипт `platform.js` только подсвечивает систему посетителя (бейдж «Ваша система», доступные файлы для неё — наверх, подсказка для iPhone и компьютера); без JavaScript страница та же, Android — первым. CSP `default-src 'self'` запрещает встроенные стили и скрипты — поэтому их нет.

Тексты страницы — `site/text.go` (оба языка рядом), разметка — `site/templates/page.html.tmpl`, стили — `site/static/style.css` (палитра приложения из `app/lib/ui/theme.dart`). Тест — `go test ./site/`: поддельные релизы → ожидаемые файлы, `releases.json`, все ссылки разрешаются, внешних адресов, кроме репозитория, нет.

### Проверить локально

```sh
make site-image                                  # docker build -t kvn-site:<версия>-<время> build/site
docker run --rm -p 127.0.0.1:8080:8080 --read-only --tmpfs /tmp --cap-drop ALL kvn-site:<тег>
curl -I http://127.0.0.1:8080/releases/<v>/kvn-<v>-android-arm64.apk
```

nginx (образ `nginxinc/nginx-unprivileged`, uid 101, порт 8080): `.apk` — `application/vnd.android.package-archive`, архивы и APK — `Content-Disposition: attachment`, `/releases/` и `/assets/` — `Cache-Control: public, max-age=31536000, immutable`, страница, `releases.json` и 404 — `no-cache` (с `ETag`), диапазоны (`Range`) работают, только GET/HEAD, `/healthz` для проб. Заголовки: CSP, `nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options`, COOP, `Permissions-Policy`; HSTS добавляет ingress. В журнале нет адресов и User-Agent посетителей.

## Развёртывание (microk8s)

**Как файлы попадают в под: они в образе.** Каждый `make site-image` собирает образ со всеми версиями; каждая версия — отдельный слой, от старой к новой, поэтому новый образ переиспользует слои прежних версий: в реестр и на узел едут только новые файлы и страница. Почему так, а не PersistentVolume: на одном узле это проще всего — нет класса хранилища, нет шага копирования в кластер с правами на запись, нет состояния в кластере, которое нужно бэкапить; откат — прежний образ; старые версии остаются в каждом новом образе. Цена — образ растёт с каждой версией (около 250 МБ на релиз), но хранится каждая версия в реестре один раз. Если образ станет слишком большим или реестра нет, — `components/pvc` (ниже).

Один раз: скопировать `site/k8s/overlays/example` в `site/k8s/overlays/local` (в `.gitignore`) и вписать значения кластера.

```sh
make site-push SITE_IMAGE=localhost:32000/kvn-site     # сборка и push; печатает тег
cd site/k8s/overlays/local
kustomize edit set image kvn-site=localhost:32000/kvn-site:<тег>   # или поправить newTag руками
kubectl apply -k .
kubectl -n kvn-site rollout status deploy/kvn-site
curl -sI https://kvn.4qube.ru/releases.json
```

Проверить манифесты без кластера: `kubectl kustomize site/k8s/overlays/local`.

Что выяснилось при первом развёртывании (2026-12-19, microk8s на одном узле amd64):

- **Архитектура образа.** Образ собирается под архитектуру машины релиза; если узел другой — `SITE_PLATFORM=linux/amd64` (в образе только nginx и файлы, сборка под чужую архитектуру быстрая). Иначе под падает с `exec format error`.
- **Push во встроенный реестр с другой машины.** Реестр microk8s слушает по HTTP на `<узел>:32000`, а Docker без настройки ходит по HTTP только на `localhost`. На macOS с Docker Desktop достаточно временного проброса внутри его ВМ: `docker run -d --rm --name regfwd --network host alpine/socat TCP-LISTEN:32000,fork,reuseaddr TCP:<адрес узла>:32000`, затем обычный `make site-push SITE_IMAGE=localhost:32000/kvn-site SITE_PLATFORM=linux/amd64` и `docker stop regfwd`. Имя образа при этом то же, под которым его видит узел.
- **cert-manager и профиль безопасности.** Пространство имён в `base` требует профиль `restricted`. Если cert-manager кластера запускает под проверки HTTP-01 без такого контекста (старые версии), сертификат не выдаётся: в `kubectl -n kvn-site describe challenge` — `violates PodSecurity "restricted"`. Тогда в overlay ослабить `enforce` до `baseline` (закомментированный патч в `overlays/example`); под сайта по-прежнему соответствует `restricted`.

**Откат:** `kubectl -n kvn-site rollout undo deploy/kvn-site` (или прежний тег в overlay и `kubectl apply -k`). Отозвать версию: убрать её каталог из входа генератора и выкатить новый образ.

**Где хранятся опубликованные релизы.** На машине, где делается релиз, — `build/release/<версия>/` (`make clean` его не трогает; держите резервную копию вне репозитория). Генератору нужны все версии, которые должны остаться на сайте. Если каталог пропал, его можно достать из текущего образа:

```sh
docker create --name kvn-site-x <образ> && docker cp kvn-site-x:/srv/www/releases/<версия> build/release/ && docker rm kvn-site-x
```

### Файлы на томе (components/pvc)

Включить `../../components/pvc` в overlay и задать `storageClassName` (microk8s: `microk8s-hostpath`). Том (RWO, 10 Gi) монтируется только для чтения поверх `/srv/www`, стратегия — `Recreate`. Наполнять — временным подом с тем же томом на запись:

```sh
kubectl -n kvn-site run kvn-site-fill --image=busybox:1.37 --restart=Never --overrides='{"spec":{
  "securityContext":{"runAsNonRoot":true,"runAsUser":101,"runAsGroup":101,"fsGroup":101,"seccompProfile":{"type":"RuntimeDefault"}},
  "containers":[{"name":"fill","image":"busybox:1.37","command":["sleep","3600"],
    "securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}},
    "volumeMounts":[{"name":"www","mountPath":"/srv/www"}]}],
  "volumes":[{"name":"www","persistentVolumeClaim":{"claimName":"kvn-site-www"}}]}}'
kubectl -n kvn-site exec kvn-site-fill -- mkdir -p /srv/www/releases
kubectl -n kvn-site cp build/site/releases/. kvn-site-fill:/srv/www/releases/   # сначала файлы,
kubectl -n kvn-site cp build/site/www/. kvn-site-fill:/srv/www/                 # потом страница
kubectl -n kvn-site exec kvn-site-fill -- ls -R /srv/www | head
kubectl -n kvn-site delete pod kvn-site-fill
```

Если под не может писать в том (`microk8s-hostpath` не применяет `fsGroup`), каталог тома на узле нужно один раз отдать uid 101. Этот путь не проверялся на настоящем кластере.

Старые версии остаются на томе; образ тогда можно собирать из одной (любой) версии — его `/srv/www` закрыт томом.

### Параметры кластера (узнать у владельца)

1. Класс ingress (`ingressClassName`; microk8s addon `ingress` — `public`) и как домен `kvn.4qube.ru` доходит до кластера снаружи (DNS, проброс 80/443).
2. TLS: есть ли cert-manager и имя (Cluster)Issuer — или готовый секрет с сертификатом (имя секрета).
3. Реестр, из которого кластер берёт образы (встроенный `localhost:32000` или другой), и как в него пушить с машины релиза.
4. Только для `components/pvc`: класс хранилища и размер тома.
5. Доступ `kubectl` к кластеру (kubeconfig) для `kubectl apply -k`.

## Добавить платформу

1. Скрипт: собрать файл и положить в каталог релиза под именем `kvn-<v>-[cli-]<platform>-<arch>.<ext>` (например, `kvn-<v>-macos-universal.dmg`, после issue #12 — подписанный и нотаризованный). Новая платформа, архитектура или расширение — в списки `internal/release` (`Platforms`, `Archs`, `Exts`).
2. Сайт: карточка уже есть (macOS, Windows, iOS); она становится «Доступно», как только в последнем релизе есть файл её `platform` и `kind`. Проверить тексты карточки (`Lead`, `Steps`) и подписи файлов (`Labels`) в `site/text.go` на обоих языках. Новая карточка — строка в `cards` и тексты.
3. nginx: тип и `Content-Disposition` для нового расширения (`site/image/nginx.conf`).
