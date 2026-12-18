import Cocoa
import CoreImage
import FlutterMacOS
import UniformTypeIdentifiers

/// "kvn/platform": what the UI needs from the system besides the core —
/// app info, picking a file (text, or an image with a QR code), sharing
/// and saving text, kvn:// links opened by the system, and the app's
/// language for the menu (AppLanguage).
final class PlatformBridge: NSObject {
  static let maxText = 64 * 1024
  /// The most a caller may ask for (imported route lists, docs/M5.md 6.3),
  /// as on Android.
  static let maxTextCap = 8 * 1024 * 1024

  private let channel: FlutterMethodChannel
  private weak var window: NSWindow?
  private var pendingLink: String?

  init(messenger: FlutterBinaryMessenger, window: NSWindow) {
    channel = FlutterMethodChannel(name: "kvn/platform", binaryMessenger: messenger)
    self.window = window
    super.init()
    channel.setMethodCallHandler { [weak self] call, result in self?.handle(call, result) }
  }

  private func handle(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
    let args = call.arguments as? [String: Any] ?? [:]
    switch call.method {
    case "appInfo":
      result(appInfo())
    case "takeLink":
      result(pendingLink)
      pendingLink = nil
    case "pickFile":
      // Larger texts on request (imported route lists), up to a cap.
      let asked = args["maxBytes"] as? Int ?? 0
      pickFile(maxBytes: asked > 0 ? min(asked, Self.maxTextCap) : Self.maxText, result)
    case "shareText":
      shareText(args["text"] as? String ?? "")
      result(true)
    case "saveText":
      saveText(args["text"] as? String ?? "", fileName: args["fileName"] as? String ?? "kvn.txt", result)
    case "appLanguage":
      // The UI's settings file is the truth on macOS; it tells us.
      result(nil)
    case "setAppLanguage":
      AppLanguage.set(args["code"] as? String ?? "")
      result(nil)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  /// A kvn:// link from the system.
  func receive(_ url: URL) {
    guard url.scheme?.lowercased() == "kvn" else { return }
    pendingLink = url.absoluteString
    channel.invokeMethod("linkAvailable", arguments: nil)
  }

  private func appInfo() -> [String: Any] {
    let info = Bundle.main.infoDictionary ?? [:]
    var size = 0
    sysctlbyname("hw.model", nil, &size, nil, 0)
    var model = [CChar](repeating: 0, count: max(size, 1))
    sysctlbyname("hw.model", &model, &size, nil, 0)
    return [
      "name": info["CFBundleName"] as? String ?? "",
      "version": info["CFBundleShortVersionString"] as? String ?? "",
      "build": info["CFBundleVersion"] as? String ?? "",
      "platform": "macos",
      "os": "macOS " + ProcessInfo.processInfo.operatingSystemVersionString,
      "device": String(cString: model),
      "canScanQr": false,
      // The packet tunnel extension is usable (signed with its entitlement).
      "systemVpn": SystemVpn.shared.available,
      // Private directory for the UI's own settings (language).
      "settingsDir": FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].path,
    ]
  }

  // An image is decoded as a QR code; anything else is read as text.
  private func pickFile(maxBytes: Int, _ result: @escaping FlutterResult) {
    let panel = NSOpenPanel()
    panel.canChooseFiles = true
    panel.canChooseDirectories = false
    panel.allowsMultipleSelection = false
    let done: (NSApplication.ModalResponse) -> Void = { response in
      guard response == .OK, let url = panel.url else {
        result(nil)
        return
      }
      DispatchQueue.global(qos: .userInitiated).async {
        let out = Self.read(url, maxBytes: maxBytes)
        DispatchQueue.main.async { result(out) }
      }
    }
    if let window { panel.beginSheetModal(for: window, completionHandler: done) } else { panel.begin(completionHandler: done) }
  }

  private static func read(_ url: URL, maxBytes: Int) -> [String: Any?] {
    let type = (try? url.resourceValues(forKeys: [.contentTypeKey]))?.contentType
    if let type, type.conforms(to: .image) {
      return ["kind": "image", "text": decodeQR(url)]
    }
    guard let handle = try? FileHandle(forReadingFrom: url) else { return ["kind": "error", "text": nil] }
    defer { try? handle.close() }
    let data = (try? handle.read(upToCount: maxBytes + 1)) ?? Data()
    if data.count > maxBytes { return ["kind": "too_large", "text": nil] }
    return ["kind": "text", "text": String(decoding: data, as: UTF8.self)]
  }

  private static func decodeQR(_ url: URL) -> String? {
    guard let image = CIImage(contentsOf: url),
      let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
    else { return nil }
    for feature in detector.features(in: image) {
      if let qr = feature as? CIQRCodeFeature, let text = qr.messageString { return text }
    }
    return nil
  }

  private func shareText(_ text: String) {
    guard let view = window?.contentView else { return }
    let picker = NSSharingServicePicker(items: [text])
    let rect = NSRect(x: view.bounds.midX - 1, y: view.bounds.midY - 1, width: 2, height: 2)
    picker.show(relativeTo: rect, of: view, preferredEdge: .minY)
  }

  private func saveText(_ text: String, fileName: String, _ result: @escaping FlutterResult) {
    let panel = NSSavePanel()
    panel.nameFieldStringValue = fileName
    panel.canCreateDirectories = true
    let done: (NSApplication.ModalResponse) -> Void = { response in
      guard response == .OK, let url = panel.url else {
        result(false)
        return
      }
      do {
        try text.write(to: url, atomically: true, encoding: .utf8)
        result(true)
      } catch {
        result(false)
      }
    }
    if let window { panel.beginSheetModal(for: window, completionHandler: done) } else { panel.begin(completionHandler: done) }
  }
}

/// The app's language for native texts: the main menu now, and what
/// AppKit adds itself (Services, dictation, full screen, standard panels)
/// from the next launch on, through the app's AppleLanguages default. The
/// UI's own setting (Settings → Language, "as in the system" included)
/// is the truth; it is sent here at every start and change.
enum AppLanguage {
  private static let key = "KvnAppLanguage"
  static let supported = ["en", "ru"]

  static func set(_ code: String) {
    let d = UserDefaults.standard
    d.set(code, forKey: key)
    if code.isEmpty {
      d.removeObject(forKey: "AppleLanguages")
    } else {
      d.set([code], forKey: "AppleLanguages")
    }
    MenuLanguage.apply(effective)
  }

  /// The chosen language, or the first of the system's that the app has.
  static var effective: String {
    if let code = UserDefaults.standard.string(forKey: key), supported.contains(code) { return code }
    let system = UserDefaults(suiteName: UserDefaults.globalDomain)?.stringArray(forKey: "AppleLanguages")
      ?? Locale.preferredLanguages
    for tag in system {
      let code = String(tag.prefix(while: { $0 != "-" && $0 != "_" }))
      if supported.contains(code) { return code }
    }
    return "en"
  }
}

/// Titles of the main menu (Base.lproj/MainMenu.xib, English) in the app's
/// language, with the app's name for the template's APP_NAME.
enum MenuLanguage {
  private static var originals: [ObjectIdentifier: String] = [:]

  static func apply(_ language: String) {
    guard let menu = NSApp.mainMenu else { return }
    let name = Bundle.main.object(forInfoDictionaryKey: "CFBundleName") as? String ?? "kvn"
    func title(_ english: String) -> String {
      // FlutterAppDelegate may have put the name in already.
      let key = english.replacingOccurrences(of: name, with: "APP_NAME")
      let t = language == "ru" ? (russian[key] ?? key) : key
      return t.replacingOccurrences(of: "APP_NAME", with: name)
    }
    func walk(_ menu: NSMenu) {
      for item in menu.items where !item.isSeparatorItem {
        let id = ObjectIdentifier(item)
        let english = originals[id] ?? item.title
        originals[id] = english
        item.title = title(english)
        if let sub = item.submenu {
          let sid = ObjectIdentifier(sub)
          let subEnglish = originals[sid] ?? sub.title
          originals[sid] = subEnglish
          sub.title = title(subEnglish)
          walk(sub)
        }
      }
    }
    walk(menu)
  }

  // As in macOS's own Russian menus.
  private static let russian: [String: String] = [
    "About APP_NAME": "О программе APP_NAME",
    "Preferences…": "Настройки…",
    "Services": "Службы",
    "Hide APP_NAME": "Скрыть APP_NAME",
    "Hide Others": "Скрыть остальные",
    "Show All": "Показать все",
    "Quit APP_NAME": "Завершить APP_NAME",
    "Edit": "Правка",
    "Undo": "Отменить",
    "Redo": "Повторить",
    "Cut": "Вырезать",
    "Copy": "Скопировать",
    "Paste": "Вставить",
    "Paste and Match Style": "Вставить и сохранить стиль",
    "Delete": "Удалить",
    "Select All": "Выбрать все",
    "Find": "Найти",
    "Find…": "Найти…",
    "Find and Replace…": "Найти и заменить…",
    "Find Next": "Найти далее",
    "Find Previous": "Найти ранее",
    "Use Selection for Find": "Найти выбранное",
    "Jump to Selection": "Перейти к выбранному",
    "Spelling and Grammar": "Правописание и грамматика",
    "Show Spelling and Grammar": "Показать правописание и грамматику",
    "Check Document Now": "Проверить документ",
    "Check Spelling While Typing": "Проверять правописание при вводе",
    "Check Grammar With Spelling": "Проверять грамматику и правописание",
    "Correct Spelling Automatically": "Автоматически исправлять правописание",
    "Substitutions": "Замены",
    "Show Substitutions": "Показать замены",
    "Smart Copy/Paste": "Смарт-копирование и вставка",
    "Smart Quotes": "Смарт-кавычки",
    "Smart Dashes": "Смарт-тире",
    "Smart Links": "Смарт-ссылки",
    "Data Detectors": "Распознавание данных",
    "Text Replacement": "Замена текста",
    "Transformations": "Преобразования",
    "Make Upper Case": "Все прописные",
    "Make Lower Case": "Все строчные",
    "Capitalize": "Каждое слово с прописной",
    "Speech": "Речь",
    "Start Speaking": "Начать чтение вслух",
    "Stop Speaking": "Остановить чтение вслух",
    "View": "Вид",
    "Enter Full Screen": "Войти в полноэкранный режим",
    "Window": "Окно",
    "Minimize": "Свернуть",
    "Zoom": "Изменить масштаб",
    "Bring All to Front": "Все окна — на передний план",
    "Help": "Справка",
  ]
}
