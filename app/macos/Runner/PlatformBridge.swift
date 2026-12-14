import Cocoa
import CoreImage
import FlutterMacOS
import UniformTypeIdentifiers

/// "kvn/platform": what the UI needs from the system besides the core —
/// app info, picking a file (text, or an image with a QR code), sharing
/// and saving text, and kvn:// links opened by the system.
final class PlatformBridge: NSObject {
  static let maxText = 64 * 1024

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
      pickFile(result)
    case "shareText":
      shareText(args["text"] as? String ?? "")
      result(true)
    case "saveText":
      saveText(args["text"] as? String ?? "", fileName: args["fileName"] as? String ?? "kvn.txt", result)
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
  private func pickFile(_ result: @escaping FlutterResult) {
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
        let out = Self.read(url)
        DispatchQueue.main.async { result(out) }
      }
    }
    if let window { panel.beginSheetModal(for: window, completionHandler: done) } else { panel.begin(completionHandler: done) }
  }

  private static func read(_ url: URL) -> [String: Any?] {
    let type = (try? url.resourceValues(forKeys: [.contentTypeKey]))?.contentType
    if let type, type.conforms(to: .image) {
      return ["kind": "image", "text": decodeQR(url)]
    }
    guard let handle = try? FileHandle(forReadingFrom: url) else { return ["kind": "error", "text": nil] }
    defer { try? handle.close() }
    let data = (try? handle.read(upToCount: maxText + 1)) ?? Data()
    if data.count > maxText { return ["kind": "too_large", "text": nil] }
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
