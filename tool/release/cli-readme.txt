kvn @VERSION@ — командная строка админа / admin command line

kvn — VPN, который вы ставите на свой сервер для себя и своей семьи.
Это архив с CLI админа: kvn (kvn.exe на Windows) и агенты для серверов
kvn-agent-linux-amd64 и kvn-agent-linux-arm64. Агенты должны лежать
рядом с kvn: при установке сервера kvn загружает их туда по SSH.

Запуск (без аргументов kvn печатает список команд):
  ./kvn
  ./kvn init --name "Моя сеть"
  ./kvn server add --host АДРЕС_СЕРВЕРА

xray-core для серверов в архив не входит: при добавлении первого сервера
kvn скачивает закреплённую версию с GitHub и сверяет SHA-256. Если GitHub
недоступен, положите архивы релиза (Xray-linux-64.zip,
Xray-linux-arm64-v8a.zip) в каталог и укажите его в KVN_XRAY_CACHE.

macOS: файл, скачанный браузером, Gatekeeper не даст запустить (сборка не
нотаризована). Снимите карантин: xattr -dr com.apple.quarantine .
(в распакованном каталоге) или скачайте архив через curl.

Исходный код: https://github.com/kmpavloff/kvn

---

This archive holds the kvn admin CLI and the node agents, which must stay
next to kvn. xray-core is not included: kvn downloads the pinned release
from GitHub when the first server is added (or set KVN_XRAY_CACHE to a
directory with the release archives). On macOS remove the quarantine flag
(xattr -dr com.apple.quarantine .) or download with curl.
