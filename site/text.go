package main

import (
	"fmt"
	"html/template"
	"strings"
	"time"
)

// card is one platform on the page. Adding a platform: a card here, its
// texts in both languages below and, for an app file, nothing else: the
// card turns "available" when the latest release has a file with this
// platform and kind (internal/release.Platforms, Kinds).
type card struct {
	ID string
	// Platform and Kind select the files of the card; Platform "" takes
	// every platform of Kind (the CLI).
	Platform string
	Kind     string
}

var cards = []card{
	{ID: "android", Platform: "android", Kind: "app"},
	{ID: "macos", Platform: "macos", Kind: "app"},
	{ID: "windows", Platform: "windows", Kind: "app"},
	{ID: "ios", Platform: "ios", Kind: "app"},
	{ID: "cli", Kind: "cli"},
}

// cardText is what a card says in one language.
type cardText struct {
	Title string
	// Lead is under the title when files are available.
	Lead string
	// Soon replaces the files while the card is "in progress".
	Soon string
	// Steps are the install notes (HTML: <code>, <b>).
	Steps []template.HTML
}

// text is the page in one language.
type text struct {
	Lang       string // html lang
	Locale     string // og:locale
	Title      string
	Desc       string // meta description
	Tagline    string
	About      [2]string // what kvn is, two sentences
	Skip       string
	Download   string // "Download for Android" on the main button
	AllFiles   string
	NoteIOS    string
	NoteDesk   string
	Version    string
	Downloads  string
	Available  string
	InProgress string
	YourOS     string
	HowInstall string
	SHA        string
	Cards      map[string]cardText
	Labels     map[string]string // file labels by "kind/platform/arch"
	Verify     string
	VerifyText []template.HTML
	VerifyCmd  [][2]string // OS, command
	SignerText template.HTML
	Honest     string
	HonestText []string
	Older      string
	NoOlder    string
	Sums       string
	Manifest   string
	Source     string
	Index      string
	NotFound   string
	BackHome   string
	OtherLang  string // name of the other language in it
	Months     [12]string
	MB         string
	Decimal    string
}

func (t *text) date(d string) string {
	tm, err := time.Parse(time.DateOnly, d)
	if err != nil {
		return d
	}
	return fmt.Sprintf("%d %s %d", tm.Day(), t.Months[tm.Month()-1], tm.Year())
}

// size formats bytes in decimal megabytes (as phones and macOS show them).
func (t *text) size(n int64) string {
	s := fmt.Sprintf("%.1f", float64(n)/1e6)
	if n < 100_000 {
		s = fmt.Sprintf("%.2f", float64(n)/1e6)
	}
	return strings.Replace(s, ".", t.Decimal, 1) + " " + t.MB
}

func (t *text) label(kind, platform, arch string) string {
	if l, ok := t.Labels[kind+"/"+platform+"/"+arch]; ok {
		return l
	}
	return platform + " " + arch
}

var ru = text{
	Lang:     "ru",
	Locale:   "ru_RU",
	Title:    "kvn — свой VPN для себя и семьи",
	Desc:     "kvn — VPN, который вы запускаете на своём сервере для себя и своей семьи. Приложение для Android и командная строка для админа.",
	Tagline:  "Свой VPN на своём сервере",
	About:    [2]string{"kvn — VPN, который вы запускаете на собственном сервере для себя и своей семьи.", "Вы арендуете сервер, kvn сам его настраивает, а близкие подключаются по приглашению из приложения."},
	Skip:     "К загрузкам",
	Download: "Скачать для Android",
	AllFiles: "Все файлы и другие системы",
	NoteIOS:  "Приложения для iPhone пока нет — оно в работе.",
	NoteDesk: "Открыли с компьютера? Приложение ставится на телефон: отправьте себе ссылку на эту страницу. Для админа ниже есть командная строка.",
	Version:  "Версия",

	Downloads:  "Скачать",
	Available:  "Доступно",
	InProgress: "В работе",
	YourOS:     "Ваша система",
	HowInstall: "Как установить",
	SHA:        "SHA-256",
	Cards: map[string]cardText{
		"android": {
			Title: "Android",
			Lead:  "Приложение для админа и для близких. Android 7.0 или новее.",
			Soon:  "Приложение для Android готовится к выпуску.",
			Steps: []template.HTML{
				"Скачайте файл: почти всем телефонам подходит <b>arm64</b>.",
				"Откройте его из загрузок. Android попросит разрешить установку из браузера: «Настройки» → «Установка неизвестных приложений» → ваш браузер → «Разрешить». После установки разрешение можно снова выключить.",
				"Google Play Защита может предупредить, что приложение неизвестно, и предложить проверить его. Это обычное предупреждение для приложений не из Google Play: нажмите «Всё равно установить» (иногда сначала «Подробнее»). Если сомневаетесь в файле — сверьте контрольную сумму.",
				"Обновление — новая версия ставится поверх старой, подключения сохраняются. Если kvn был установлен не с этого сайта (например, тестовая сборка), сначала удалите его: Android не обновляет приложение, подписанное другим ключом.",
			},
		},
		"macos": {
			Title: "macOS",
			Lead:  "Приложение для админа и для близких. macOS 13 или новее.",
			Soon:  "Приложение для Mac выйдет после подписи и нотаризации Apple — без них macOS не пустит VPN-модуль. Пока сетью можно управлять с Mac из командной строки.",
			Steps: []template.HTML{
				"Откройте скачанный файл и перенесите kvn в «Программы».",
				"При первом подключении macOS попросит разрешить добавить конфигурацию VPN.",
			},
		},
		"windows": {
			Title: "Windows",
			Soon:  "Приложение для Windows в работе.",
		},
		"ios": {
			Title: "iPhone и iPad",
			Soon:  "Приложение для iOS в работе. iOS не ставит приложения из произвольных файлов: раздача будет через TestFlight или на заранее зарегистрированные устройства.",
		},
		"cli": {
			Title: "Командная строка",
			Lead:  "Для админа: создать сеть, поставить серверы, добавить людей и устройства из терминала. На сервере нужен Debian 12+ или Ubuntu 22.04+ и вход по SSH (root или пользователь с sudo).",
			Soon:  "Сборки командной строки готовятся.",
			Steps: []template.HTML{
				"Распакуйте архив: <code>tar xzf kvn-…-cli-linux-amd64.tar.gz</code> (на Windows — zip).",
				"Запустите <code>./kvn</code> в распакованной папке — он покажет список команд. Файлы <code>kvn-agent-linux-*</code> должны лежать рядом с <code>kvn</code>: это агенты, которые kvn ставит на серверы.",
				"macOS не даст запустить файл, скачанный браузером: сборка не нотаризована. Снимите метку карантина — <code>xattr -dr com.apple.quarantine kvn-…</code> — или скачайте архив через <code>curl -LO</code>.",
				"xray для серверов kvn скачивает с GitHub при добавлении первого сервера и сверяет контрольную сумму. Если GitHub недоступен, см. <code>KVN_XRAY_CACHE</code> в README.txt из архива.",
				"Сборка для Windows собирается, но на Windows пока не проверялась.",
			},
		},
	},
	Labels: map[string]string{
		"app/android/arm64":     "arm64 — для большинства телефонов",
		"app/android/x86_64":    "x86_64 — эмуляторы и некоторые Chromebook",
		"app/macos/universal":   "Apple Silicon и Intel",
		"cli/macos/arm64":       "macOS, Apple Silicon (arm64)",
		"cli/macos/amd64":       "macOS, Intel (amd64)",
		"cli/linux/amd64":       "Linux, amd64",
		"cli/linux/arm64":       "Linux, arm64",
		"cli/windows/amd64":     "Windows, amd64",
		"cli/windows/arm64":     "Windows, arm64",
		"app/windows/amd64":     "Windows, amd64",
		"app/windows/arm64":     "Windows, arm64",
		"app/macos/arm64":       "Apple Silicon",
		"app/macos/amd64":       "Intel",
		"app/android/universal": "все устройства",
	},
	Verify: "Как проверить файл",
	VerifyText: []template.HTML{
		"У каждого файла указана контрольная сумма SHA-256, все суммы версии — в файле <code>SHA256SUMS</code>. Посчитайте сумму скачанного файла и сравните:",
	},
	VerifyCmd: [][2]string{
		{"macOS", "shasum -a 256 ФАЙЛ"},
		{"Linux", "sha256sum ФАЙЛ"},
		{"Windows (PowerShell)", "Get-FileHash ФАЙЛ"},
	},
	SignerText: "APK подписан ключом проекта, одним и тем же для всех версий: обновление с другой подписью Android не поставит. Отпечаток сертификата (SHA-256) — проверить его можно командой <code>apksigner verify --print-certs ФАЙЛ</code>:",
	Honest:     "Что важно знать",
	HonestText: []string{
		"Нужен свой сервер — VPS с Linux, к которому есть доступ по SSH. Сервер и всё, что на нём, принадлежит вам; разработчики kvn ваш трафик не получают.",
		"kvn не делает вас анонимным: провайдер видит, что вы подключены к своему серверу, а сайты — адрес сервера. И никто не обещает, что VPN заработает в любой сети.",
		"Контрольная сумма защищает от испорченной загрузки. Если подменить весь сайт, подменят и суммы: для полной уверенности соберите kvn из исходников.",
	},
	Older:    "Предыдущие версии",
	NoOlder:  "Это первая версия.",
	Sums:     "SHA256SUMS",
	Manifest: "release.json",
	Source:   "Исходный код",
	Index:    "Список версий для программ",
	NotFound: "Такой страницы нет.",
	BackHome: "На главную",
	Months: [12]string{"января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа",
		"сентября", "октября", "ноября", "декабря"},
	MB:        "МБ",
	Decimal:   ",",
	OtherLang: "English",
}

var en = text{
	Lang:     "en",
	Locale:   "en_US",
	Title:    "kvn — your own VPN for you and your family",
	Desc:     "kvn is a VPN you run on your own server for yourself and your family. An Android app and a command line for the admin.",
	Tagline:  "Your own VPN on your own server",
	About:    [2]string{"kvn is a VPN you run on your own server for yourself and your family.", "You rent a server, kvn sets it up, and your family joins with an invitation from the app."},
	Skip:     "Skip to downloads",
	Download: "Download for Android",
	AllFiles: "All files and other systems",
	NoteIOS:  "There is no iPhone app yet — it is in progress.",
	NoteDesk: "On a computer? The app goes on a phone: send yourself a link to this page. The admin command line is below.",
	Version:  "Version",

	Downloads:  "Download",
	Available:  "Available",
	InProgress: "In progress",
	YourOS:     "Your system",
	HowInstall: "How to install",
	SHA:        "SHA-256",
	Cards: map[string]cardText{
		"android": {
			Title: "Android",
			Lead:  "The app for the admin and the family. Android 7.0 or later.",
			Soon:  "The Android app is being prepared for release.",
			Steps: []template.HTML{
				"Download the file: <b>arm64</b> fits almost every phone.",
				"Open it from your downloads. Android asks to allow installs from your browser: Settings → Install unknown apps → your browser → Allow. You can turn it off again afterwards.",
				"Google Play Protect may warn that the app is unknown and offer to scan it. This is the usual warning for apps not from Google Play: tap “Install anyway” (sometimes after “More details”). If in doubt, check the checksum.",
				"Updates install over the old version and keep your connections. If kvn was installed from elsewhere (a test build, say), uninstall it first: Android does not update an app signed with another key.",
			},
		},
		"macos": {
			Title: "macOS",
			Lead:  "The app for the admin and the family. macOS 13 or later.",
			Soon:  "The Mac app comes after Apple signing and notarization — without them macOS does not allow the VPN extension. Meanwhile you can run the network from a Mac with the command line.",
			Steps: []template.HTML{
				"Open the downloaded file and move kvn to Applications.",
				"On the first connection macOS asks to allow adding a VPN configuration.",
			},
		},
		"windows": {
			Title: "Windows",
			Soon:  "The Windows app is in progress.",
		},
		"ios": {
			Title: "iPhone and iPad",
			Soon:  "The iOS app is in progress. iOS does not install apps from arbitrary files: it will come through TestFlight or to pre-registered devices.",
		},
		"cli": {
			Title: "Command line",
			Lead:  "For the admin: create the network, set up servers, add people and devices from a terminal. Servers need Debian 12+ or Ubuntu 22.04+ and SSH access (root or a sudo user).",
			Soon:  "The command line builds are being prepared.",
			Steps: []template.HTML{
				"Unpack the archive: <code>tar xzf kvn-…-cli-linux-amd64.tar.gz</code> (on Windows, the zip).",
				"Run <code>./kvn</code> in the unpacked folder — it lists the commands. Keep the <code>kvn-agent-linux-*</code> files next to <code>kvn</code>: these are the agents kvn installs on servers.",
				"macOS refuses to run a file downloaded by a browser: the build is not notarized. Remove the quarantine flag — <code>xattr -dr com.apple.quarantine kvn-…</code> — or download with <code>curl -LO</code>.",
				"kvn downloads xray for servers from GitHub when the first server is added and checks its checksum. If GitHub is unreachable, see <code>KVN_XRAY_CACHE</code> in the archive’s README.txt.",
				"The Windows build compiles but has not been tested on Windows yet.",
			},
		},
	},
	Labels: map[string]string{
		"app/android/arm64":     "arm64 — most phones",
		"app/android/x86_64":    "x86_64 — emulators and some Chromebooks",
		"app/macos/universal":   "Apple Silicon and Intel",
		"cli/macos/arm64":       "macOS, Apple Silicon (arm64)",
		"cli/macos/amd64":       "macOS, Intel (amd64)",
		"cli/linux/amd64":       "Linux, amd64",
		"cli/linux/arm64":       "Linux, arm64",
		"cli/windows/amd64":     "Windows, amd64",
		"cli/windows/arm64":     "Windows, arm64",
		"app/windows/amd64":     "Windows, amd64",
		"app/windows/arm64":     "Windows, arm64",
		"app/macos/arm64":       "Apple Silicon",
		"app/macos/amd64":       "Intel",
		"app/android/universal": "all devices",
	},
	Verify: "How to check a file",
	VerifyText: []template.HTML{
		"Every file has its SHA-256 checksum next to it; all checksums of a version are in <code>SHA256SUMS</code>. Compute the checksum of the downloaded file and compare:",
	},
	VerifyCmd: [][2]string{
		{"macOS", "shasum -a 256 FILE"},
		{"Linux", "sha256sum FILE"},
		{"Windows (PowerShell)", "Get-FileHash FILE"},
	},
	SignerText: "The APK is signed with the project’s key, the same for every version: Android refuses an update with another signature. The certificate fingerprint (SHA-256) — check it with <code>apksigner verify --print-certs FILE</code>:",
	Honest:     "Good to know",
	HonestText: []string{
		"You need your own server — a Linux VPS you can reach over SSH. The server and everything on it are yours; the kvn developers do not get your traffic.",
		"kvn does not make you anonymous: your provider sees that you connect to your server, and websites see the server’s address. Nobody can promise the VPN works on every network.",
		"A checksum protects against a broken download. Whoever replaces the whole site replaces the checksums too: to be sure, build kvn from source.",
	},
	Older:    "Previous versions",
	NoOlder:  "This is the first version.",
	Sums:     "SHA256SUMS",
	Manifest: "release.json",
	Source:   "Source code",
	Index:    "Version list for programs",
	NotFound: "There is no such page.",
	BackHome: "Home",
	Months: [12]string{"January", "February", "March", "April", "May", "June", "July", "August",
		"September", "October", "November", "December"},
	MB:        "MB",
	Decimal:   ".",
	OtherLang: "Русский",
}
