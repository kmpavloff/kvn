import FlutterMacOS
import Foundation
import Kvn

/// The core for the whole app process (docs/M2.md, section 2). Events
/// are delivered to the attached Flutter sink on the main thread; while
/// nothing listens they wait in a bounded queue.
final class CoreHolder: NSObject, KvncoreEventListenerProtocol {
  static let shared = CoreHolder()

  private let lock = NSLock()
  private var core: KvncoreCore?
  private var sink: FlutterEventSink?
  private var pending: [String] = []
  private let maxPending = 2000

  private var observers: [(type: String, f: ([String: Any]) -> Void)] = []

  /// Observes profile.changed events (their data: "id" of the connection
  /// in use and its "state", absent when there is none); main thread.
  func addProfileObserver(_ f: @escaping ([String: Any]) -> Void) { addObserver("profile.changed", f) }

  /// Observes events of one type (their data); main thread.
  func addObserver(_ type: String, _ f: @escaping ([String: Any]) -> Void) {
    DispatchQueue.main.async { self.observers.append((type, f)) }
  }

  // KvncoreEventListener: called on a Go thread, in order.
  func onEvent(_ eventJSON: String?) {
    guard let json = eventJSON else { return }
    DispatchQueue.main.async {
      let wanted = self.observers.filter { json.contains("\"\($0.type)\"") }
      if !wanted.isEmpty, let d = json.data(using: .utf8),
        let e = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
        let type = e["type"] as? String,
        let data = e["data"] as? [String: Any]
      {
        for o in wanted where o.type == type { o.f(data) }
      }
      if let sink = self.sink {
        sink(json)
      } else {
        if self.pending.count == self.maxPending { self.pending.removeFirst() }
        self.pending.append(json)
      }
    }
  }

  func attach(_ sink: @escaping FlutterEventSink) {
    self.sink = sink
    let queued = pending
    pending.removeAll()
    for json in queued { sink(json) }
  }

  func detach() { sink = nil }

  private var baseDir: URL?

  /// Opens the core once; returns a response envelope (JSON). `dataDir`
  /// (debug builds only, for integration tests) puts the core's data into
  /// a separate directory so a test starts from a clean state without
  /// touching the app's real data.
  func open(dataDir: String?) -> String {
    lock.lock()
    defer { lock.unlock() }
    if core != nil { return Self.ok(info()) }
    var dir = NodeAssets.baseDir
    #if DEBUG
      // Also from the command line (app/tool/macos_vpn_check.sh): open -a
      // kvn.app --args -KvnDataDir it-vpncheck
      let dataDir = dataDir ?? UserDefaults.standard.string(forKey: "KvnDataDir")
      if let dataDir, dataDir.range(of: "^[A-Za-z0-9._-]{1,64}$", options: .regularExpression) != nil {
        dir = dir.deletingLastPathComponent().appendingPathComponent("kvn-\(dataDir)", isDirectory: true)
      }
    #endif
    var key: Data
    do {
      key = try StorageKey.load()
    } catch let e as StorageKey.Unavailable {
      return Self.error("storage_key_unavailable", e.message)
    } catch {
      return Self.error("storage_key_unavailable", "the storage key is unavailable")
    }
    defer { key.resetBytes(in: 0..<key.count) }
    let config: [String: Any] = [
      "base_dir": dir.path,
      "agent_dir": NodeAssets.dir("agents").path,
      "xray_dir": NodeAssets.dir("xray").path,
      "xray_download": true,
    ]
    let configJSON = String(data: try! JSONSerialization.data(withJSONObject: config), encoding: .utf8)!
    var err: NSError?
    let c = KvncoreOpen(configJSON, key, self, &err)
    guard let c else {
      // The error text is the core's error JSON.
      let msg = err?.localizedDescription ?? ""
      return msg.hasPrefix("{") ? "{\"error\":\(msg)}" : Self.error("failed", msg)
    }
    core = c
    baseDir = dir
    return Self.ok(info())
  }

  func call(_ method: String, _ request: String) -> String {
    lock.lock()
    let c = core
    lock.unlock()
    guard let c else { return Self.error("closed", "the core is not open") }
    return c.call(method, requestJSON: request)
  }

  /// Stops the VPN and operations; used when the app quits.
  func close() {
    lock.lock()
    let c = core
    core = nil
    lock.unlock()
    c?.close()
  }

  func prepareAdminAssets() -> String {
    // The bundle's files are used in place (read only); nothing to unpack.
    Self.ok(["agents": NodeAssets.bundled("agents").count, "xray": NodeAssets.bundled("xray").count])
  }

  private func info() -> [String: Any] {
    [
      "platform": "macos",
      "base_dir": baseDir?.path ?? "",
      "xray_bundled": !NodeAssets.bundled("xray").isEmpty,
      "agents_bundled": !NodeAssets.bundled("agents").isEmpty,
    ]
  }

  static func ok(_ result: [String: Any]) -> String {
    let data = try! JSONSerialization.data(withJSONObject: ["result": result])
    return String(data: data, encoding: .utf8)!
  }

  static func error(_ code: String, _ message: String) -> String {
    let data = try! JSONSerialization.data(withJSONObject: ["error": ["code": code, "message": message]])
    return String(data: data, encoding: .utf8)!
  }
}

/// Files for setting up servers (agents, optionally the node's xray
/// archives): Flutter assets under assets/node/ (filled by
/// `make app-assets`), read by the core in place inside the app bundle.
enum NodeAssets {
  static var baseDir: URL {
    let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    return support.appendingPathComponent("kvn", isDirectory: true)
  }

  static func dir(_ group: String) -> URL {
    // The key is relative to the app bundle
    // (Contents/Frameworks/App.framework/Resources/flutter_assets/...).
    let key = FlutterDartProject.lookupKey(forAsset: "assets/node/\(group)")
    return Bundle.main.bundleURL.appendingPathComponent(key, isDirectory: true)
  }

  static func bundled(_ group: String) -> [String] {
    let names = (try? FileManager.default.contentsOfDirectory(atPath: dir(group).path)) ?? []
    return names.filter { !$0.hasPrefix(".") }.sorted()
  }
}

/// Channels of the core: "kvn/core" (open, call, prepareAdminAssets; run
/// off the main thread, answered on it) and "kvn/core/events".
final class CoreBridge: NSObject, FlutterStreamHandler {
  private let methods: FlutterMethodChannel
  private let events: FlutterEventChannel
  // Calls block while the method runs (up to ~30 s for network calls)
  // and may run concurrently.
  private let queue = DispatchQueue(label: "ru.fourqube.kvn.app.core", qos: .userInitiated, attributes: .concurrent)

  init(messenger: FlutterBinaryMessenger) {
    methods = FlutterMethodChannel(name: "kvn/core", binaryMessenger: messenger)
    events = FlutterEventChannel(name: "kvn/core/events", binaryMessenger: messenger)
    super.init()
    methods.setMethodCallHandler { [weak self] call, result in self?.handle(call, result) }
    events.setStreamHandler(self)
  }

  private func handle(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
    let args = call.arguments as? [String: Any] ?? [:]
    let work: () -> String
    switch call.method {
    case "open":
      let dataDir = args["dataDir"] as? String
      work = { CoreHolder.shared.open(dataDir: dataDir) }
    case "call":
      let method = args["method"] as? String ?? ""
      let request = args["request"] as? String ?? "{}"
      work = { CoreHolder.shared.call(method, request) }
    case "prepareAdminAssets":
      work = { CoreHolder.shared.prepareAdminAssets() }
    default:
      result(FlutterMethodNotImplemented)
      return
    }
    queue.async {
      let out = work()
      DispatchQueue.main.async { result(out) }
    }
  }

  func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
    CoreHolder.shared.attach(events)
    return nil
  }

  func onCancel(withArguments arguments: Any?) -> FlutterError? {
    CoreHolder.shared.detach()
    return nil
  }
}
