import Darwin
import FlutterMacOS
import Foundation
import NetworkExtension
import Security
import os

/// The system VPN on macOS (docs/M2.md, 7.2): a VPN configuration of this
/// app (NETunnelProviderManager) whose packet tunnel extension
/// (PacketTunnel.appex) runs the engine in its own process. The app's core
/// gives the extension the device profile (vpn.config, through the App
/// Group file, TunnelShared) and keeps checking access, as the Android
/// service does (docs/M2.md, 7.1):
/// - before connecting: the stored profile state, re-checked with the node
///   (profile.refresh) if it says "no access";
/// - while connected (the tunnel may have been started by the system or an
///   earlier run of the app): profile.refresh at once and every 5 minutes;
///   any profile.changed whose state is not "active" stops the tunnel and
///   tells the UI why. The app reaches the node directly: the extension
///   excludes the nodes' addresses from the tunnel, so a paused device's
///   dead tunnel does not hide the node's answer.
///
/// The engine's state for the UI comes from the system (NEVPNStatus) and
/// from the extension (vpn.state through sendProviderMessage: counters,
/// link, the server it runs), mapped to the core's vpn.state model.
///
/// Split tunnelling (docs/M5.md, 10.2 and 17.9): the profile file carries
/// the compiled rules (vpn.config). When they change while the tunnel
/// runs — the person's settings (routing.changed), the network's rules
/// with a profile (profile.changed, routing.changed with source
/// "network"), downloaded lists (routing.updated with an updated list) —
/// the file is written again and the extension takes it ("reload",
/// vpn.update): its engine restarts in the same utun, the system status
/// does not change. Downloads of lists are the app's core's, through a
/// temporary tunnel to the node (the core has no engine running here),
/// never direct.
///
/// Servers (docs/M3.md, 6.7): the extension chooses and switches servers
/// itself (kvntunnel). The app's core keeps the user's choice (vpn.select)
/// and the last working node; the profile file carries both to the
/// extension's start, a manual choice goes as a "select" message, a
/// changed profile as "reload", and access checks ask the node the
/// extension runs first.
///
/// Main thread, except the core calls (blocking) on `work`. Logs: steps and
/// error codes only.
final class SystemVpn {
  static let shared = SystemVpn()

  /// Status for the UI: {"state", "mode", "stats", "warning"?, "message"?}.
  var onStatus: (([String: Any]) -> Void)?
  /// Why the VPN stopped by itself: {"code", "state", "reason"}.
  var onNotice: (([String: Any]) -> Void)?

  private let log = Logger(subsystem: TunnelShared.logSubsystem, category: "vpn")
  private let work = DispatchQueue(label: "ru.fourqube.kvn.app.vpn")
  private var manager: NETunnelProviderManager?
  private var observer: NSObjectProtocol?
  private var lastStatus: NEVPNStatus = .invalid
  private var stats: [String: Any] = ["uplink": 0, "downlink": 0]
  private var warning: String?
  /// From the extension's vpn.state: the server it runs ("server") and
  /// whether the node answers ("link").
  private var server: [String: Any]?
  private var link: String?
  private var refreshTimer: Timer?
  private var statsTimer: Timer?
  /// The app asked for this stop, with this notice (nil: the user).
  private var stopping: (notice: [String: Any]?, waiters: [(String) -> Void])?
  private var connectWaiters: [(String) -> Void] = []
  /// The start asked by connect() has begun (the status left
  /// "disconnected"), so a later "disconnected" means it failed.
  private var connectBegan = false
  private var connectTimeout: DispatchWorkItem?

  static let refreshInterval: TimeInterval = 5 * 60

  private init() {
    CoreHolder.shared.addProfileObserver { [weak self] data in self?.onProfile(data) }
    CoreHolder.shared.addObserver("routing.changed") { [weak self] data in self?.onRouting(data) }
    CoreHolder.shared.addObserver("routing.updated") { [weak self] data in
      // Only a list whose content changed changes the rules.
      let lists = data["lists"] as? [[String: Any]] ?? []
      if lists.contains(where: { $0["updated"] as? Bool == true }) { self?.onRouting(data) }
    }
  }

  var tunnelBundleID: String { Bundle.main.object(forInfoDictionaryKey: TunnelShared.tunnelBundleKey) as? String ?? "" }

  /// The system VPN can be used: the app is signed with the packet tunnel
  /// entitlement (a development or distribution profile; ad-hoc builds are
  /// not), the extension is inside the app, and the App Group container is
  /// there. Otherwise the UI offers the test proxy and says why.
  lazy var available: Bool = {
    let why: String
    if let task = SecTaskCreateFromSelf(nil),
      let v = SecTaskCopyValueForEntitlement(task, "com.apple.developer.networking.networkextension" as CFString, nil),
      (v as? [String])?.contains("packet-tunnel-provider") == true
    {
      if let plugins = Bundle.main.builtInPlugInsURL,
        let items = try? FileManager.default.contentsOfDirectory(at: plugins, includingPropertiesForKeys: nil),
        items.contains(where: { Bundle(url: $0)?.bundleIdentifier == tunnelBundleID })
      {
        why = TunnelShared.directory() != nil ? "" : "no_app_group"
      } else {
        why = "no_extension"
      }
    } else {
      why = "no_entitlement"
    }
    log.notice("system VPN: \(why.isEmpty ? "available" : "unavailable, " + why, privacy: .public)")
    return why.isEmpty
  }()

  /// Loads this app's VPN configuration (if any) and starts following its
  /// status. Called when the UI attaches.
  func load(_ done: (() -> Void)? = nil) {
    guard available else {
      done?()
      return
    }
    NETunnelProviderManager.loadAllFromPreferences { managers, error in
      DispatchQueue.main.async {
        if let error { self.log.error("load: \((error as NSError).code, privacy: .public)") }
        let m = managers?.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == self.tunnelBundleID }
        if let m { self.attach(m) }
        self.recheckStoredAccess()
        done?()
      }
    }
  }

  private var recheckedAtLaunch = false

  /// Once per app run: if the extension was left with "no access" (the
  /// app saw a pause and stopped the tunnel), ask the node again, so that
  /// after a resume system-initiated starts (System Settings, scutil) work
  /// again without pressing Connect. A running tunnel is checked anyway.
  private func recheckStoredAccess() {
    guard !recheckedAtLaunch else { return }
    recheckedAtLaunch = true
    guard manager?.connection.status != .connected, let cfg = try? TunnelConfig.load(), cfg.access != "active" else { return }
    log.notice("stored access: \(cfg.access, privacy: .public); re-checking")
    refresh()
  }

  private func attach(_ m: NETunnelProviderManager) {
    if manager === m { return }
    if let observer { NotificationCenter.default.removeObserver(observer) }
    manager = m
    observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: m.connection, queue: .main) {
      [weak self] _ in self?.statusChanged()
    }
    lastStatus = .invalid
    statusChanged()
  }

  /// The current state as a vpn.state result.
  func state() -> [String: Any] {
    var r: [String: Any] = ["state": Self.stateName(manager?.connection.status ?? .invalid), "mode": "tun", "stats": stats]
    if let warning { r["warning"] = warning }
    if let server { r["server"] = server }
    if let link { r["link"] = link }
    return r
  }

  private static func stateName(_ s: NEVPNStatus) -> String {
    switch s {
    case .connected: return "running"
    case .connecting, .reasserting: return "starting"
    case .disconnecting: return "stopping"
    default: return "stopped"
    }
  }

  // MARK: connect

  /// Connects; `done` gets a vpn.start-like envelope or an error envelope
  /// (main thread).
  func connect(_ done: @escaping (String) -> Void) {
    guard available else {
      done(CoreHolder.error("vpn_unavailable", "this build has no usable VPN extension"))
      return
    }
    if !connectWaiters.isEmpty {
      connectWaiters.append(done)
      return
    }
    connectWaiters = [done]
    connectBegan = false
    log.notice("connect: app")
    work.async {
      let out = self.prepare()
      DispatchQueue.main.async {
        if let out { return self.finishConnect(out) }
        self.install()
      }
    }
  }

  /// Access check and the profile file for the extension; returns an error
  /// envelope, or nil when ready. `work` queue.
  private func prepare() -> String? {
    var out = CoreHolder.shared.call("profile.state", "{}")
    guard var profile = Self.result(out) else { return out }
    if Self.access(profile) != "active" {
      out = CoreHolder.shared.call("profile.refresh", "{}")
      guard let p = Self.result(out) else { return out }
      profile = p
      if Self.access(profile) != "active" {
        TunnelConfig.setAccess(Self.access(profile))
        return Self.accessDenied(profile)
      }
    }
    return writeConfig() ? nil : CoreHolder.error("vpn_unavailable", "cannot write the profile for the VPN extension")
  }

  /// Writes the current device profile for the extension, with the
  /// chosen server and the last working one (the core's profile starts
  /// with it). `work` queue.
  @discardableResult
  private func writeConfig() -> Bool {
    // With the split tunnelling rules of the connection (device and
    // network); the extension adds the local network's resolvers itself.
    let out = CoreHolder.shared.call("vpn.config", "{}")
    guard let profile = Self.result(out)?["profile"] as? [String: Any] else { return false }
    let pinned = Self.result(CoreHolder.shared.call("vpn.servers", "{}"))?["pinned"] as? String ?? ""
    // The connection the profile belongs to (several connections, issue
    // #17): another one in use later must not find this one's credentials.
    let accessID = Self.result(CoreHolder.shared.call("profile.list", "{}"))?["active"] as? String ?? ""
    var cfg = TunnelConfig(profile: profile, access: "active", server: pinned, accessID: accessID)
    cfg.prefer = cfg.firstServerID
    do {
      try cfg.save()
      return true
    } catch {
      log.error("config: write failed")
      return false
    }
  }

  private func install() {
    NETunnelProviderManager.loadAllFromPreferences { managers, _ in
      DispatchQueue.main.async {
        let m =
          managers?.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == self.tunnelBundleID }
          ?? NETunnelProviderManager()
        let proto = (m.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = self.tunnelBundleID
        // Shown in the system settings; the real addresses are in the
        // profile file. No secrets here: the system keeps this
        // configuration in a file every local user can read.
        proto.serverAddress = Bundle.main.object(forInfoDictionaryKey: "CFBundleName") as? String ?? "kvn"
        var conf: [String: Any] = ["version": TunnelConfig.version]
        #if DEBUG
          // Tests only (app/tool/macos_vpn_check.sh).
          if let routes = UserDefaults.standard.string(forKey: "KvnTestExcludedRoutes"), !routes.isEmpty {
            conf["test_excluded_routes"] = routes.split(separator: ",").map { String($0) }
          }
        #endif
        let changed =
          m.protocolConfiguration == nil || !m.isEnabled || proto.providerConfiguration as NSDictionary? != conf as NSDictionary
        proto.providerConfiguration = conf
        m.protocolConfiguration = proto
        m.localizedDescription = Bundle.main.object(forInfoDictionaryKey: "CFBundleName") as? String ?? "kvn"
        m.isEnabled = true
        m.isOnDemandEnabled = false
        guard changed else { return self.start(m) }
        // The first save asks the user to allow adding a VPN configuration.
        m.saveToPreferences { error in
          DispatchQueue.main.async {
            if let error {
              self.log.notice("save: \((error as NSError).domain, privacy: .public) \((error as NSError).code, privacy: .public)")
              return self.finishConnect(
                CoreHolder.error("vpn_permission_denied", "the VPN configuration was not saved: \(error.localizedDescription)"))
            }
            // Reload before starting, else the first start may fail with a
            // stale configuration.
            m.loadFromPreferences { _ in DispatchQueue.main.async { self.start(m) } }
          }
        }
      }
    }
  }

  private func start(_ m: NETunnelProviderManager) {
    attach(m)
    if m.connection.status == .connected { return finishConnect(Self.ok(state())) }
    do {
      try m.connection.startVPNTunnel(options: ["kvn.origin": "app" as NSString])
    } catch {
      return finishConnect(CoreHolder.error("vpn_start_failed", "the system did not start the VPN: \(error.localizedDescription)"))
    }
    let timeout = DispatchWorkItem { [weak self] in
      guard let self, !self.connectWaiters.isEmpty else { return }
      self.log.error("connect: timeout")
      self.finishConnect(CoreHolder.error("vpn_start_failed", "the VPN did not connect in time"))
      self.stop(notice: nil) { _ in }
    }
    connectTimeout = timeout
    DispatchQueue.main.asyncAfter(deadline: .now() + 45, execute: timeout)
  }

  private func finishConnect(_ envelope: String) {
    connectTimeout?.cancel()
    connectTimeout = nil
    let ws = connectWaiters
    connectWaiters = []
    for w in ws { w(envelope) }
  }

  // MARK: disconnect

  /// Disconnects; `done` gets a vpn.stop-like envelope (main thread).
  func disconnect(_ done: @escaping (String) -> Void) {
    log.notice("stop: app")
    stop(notice: nil, done)
  }

  private func stop(notice: [String: Any]?, _ done: @escaping (String) -> Void) {
    guard let m = manager, m.connection.status != .disconnected, m.connection.status != .invalid else {
      // Not connected (or only the app's own test proxy runs).
      work.async {
        _ = CoreHolder.shared.call("vpn.stop", "{}")
        DispatchQueue.main.async { done(Self.ok(["state": "stopped"])) }
      }
      if let notice { onNotice?(notice) }
      return
    }
    if stopping != nil {
      stopping!.waiters.append(done)
      if let notice { stopping!.notice = notice }
      return
    }
    stopping = (notice, [done])
    m.connection.stopVPNTunnel()
  }

  // MARK: status

  private func statusChanged() {
    guard let m = manager else { return }
    let s = m.connection.status
    let was = lastStatus
    lastStatus = s
    if s == .connecting || s == .reasserting { connectBegan = true }
    if s == .connected {
      if was != .connected { running(m) }
      if !connectWaiters.isEmpty { finishConnect(Self.ok(state())) }
    } else if was == .connected || s == .disconnected {
      stopTimers()
    }
    if s == .disconnected || s == .invalid {
      stats = ["uplink": 0, "downlink": 0]
      warning = nil
      server = nil
      link = nil
      if !connectWaiters.isEmpty && connectBegan {
        // The start failed: say why if the system knows.
        connectBegan = false
        m.connection.fetchLastDisconnectError { error in
          DispatchQueue.main.async {
            let msg = error.map { ($0 as NSError).localizedDescription } ?? "the VPN stopped while connecting"
            self.log.error("connect: failed")
            self.finishConnect(CoreHolder.error("vpn_start_failed", msg))
          }
        }
      }
      if let st = stopping {
        stopping = nil
        if let n = st.notice { onNotice?(n) }
        for w in st.waiters { w(Self.ok(["state": "stopped"])) }
      } else if was == .connected || was == .reasserting || was == .disconnecting {
        // Stopped by the system or the user outside the app (system
        // settings, menu bar, another VPN), or the extension failed.
        m.connection.fetchLastDisconnectError { error in
          DispatchQueue.main.async {
            self.log.notice("stopped outside the app")
            self.onNotice?(["code": error == nil ? "vpn_revoked" : "vpn_failed", "state": "", "reason": ""])
          }
        }
      }
    }
    onStatus?(state())
  }

  private func running(_ m: NETunnelProviderManager) {
    log.notice("running")
    // Access now and every few minutes (the stored state may be stale, and
    // the system may have started the tunnel without the app).
    refreshTimer?.invalidate()
    refreshTimer = Timer.scheduledTimer(withTimeInterval: Self.refreshInterval, repeats: true) { [weak self] _ in self?.refresh() }
    refresh()
    statsTimer?.invalidate()
    statsTimer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in self?.poll() }
    poll()
  }

  private func stopTimers() {
    refreshTimer?.invalidate()
    refreshTimer = nil
    statsTimer?.invalidate()
    statsTimer = nil
  }

  private func refresh() {
    // The node the extension runs first: its answer is the one that
    // matters for this tunnel.
    let current = server?["id"] as? String ?? ""
    work.async {
      let req = current.isEmpty ? "{}" : Self.json(["server": current])
      let out = CoreHolder.shared.call("profile.refresh", req)
      // A failure is a connection problem (the core asks the node through
      // the enrollment user before giving up): keep the tunnel. A state
      // that is not active also comes as profile.changed (onProfile).
      if let e = Self.errorCode(out) { self.log.notice("access check failed: \(e, privacy: .public)") }
    }
  }

  /// Counters from the extension, and whether the default routes really
  /// lead into the tunnel.
  private func poll() {
    guard let session = manager?.connection as? NETunnelProviderSession, session.status == .connected else { return }
    do {
      try session.sendProviderMessage(Data(TunnelMessage.state.text.utf8)) { data in
        guard let data, let s = String(data: data, encoding: .utf8), let r = Self.result(s),
          let st = r["stats"] as? [String: Any]
        else { return }
        DispatchQueue.main.async { self.took(r, st) }
      }
    } catch {
      // The extension is going away; the status change follows.
    }
    let w = TunnelShared.routesOverridden() ? "routes_overridden" : nil
    if w != warning {
      warning = w
      log.notice("routes: \(w ?? "ok", privacy: .public)")
      onStatus?(state())
    }
  }

  /// The extension's vpn.state: counters, link and server. When the
  /// node stops answering, access is checked at once: a pause looks like
  /// a dead link to the extension (it has no device key).
  private func took(_ r: [String: Any], _ st: [String: Any]) {
    stats = [
      "uplink": st["uplink"] ?? 0, "downlink": st["downlink"] ?? 0,
      "direct_uplink": st["direct_uplink"] ?? 0, "direct_downlink": st["direct_downlink"] ?? 0,
    ]
    let newLink = r["link"] as? String
    if newLink == "down" && link != "down" {
      log.notice("link: down")
      refresh()
    }
    link = newLink
    server = r["server"] as? [String: Any]
    onStatus?(state())
  }

  /// The user's choice of server, stored in the core already: the profile
  /// file for the next start, and the running extension switches now.
  /// `done` gets the extension's vpn.state-like envelope.
  func select(_ id: String, _ done: @escaping (String) -> Void) {
    work.async {
      if (try? TunnelConfig.load()) != nil { self.writeConfig() }
      DispatchQueue.main.async {
        guard let session = self.manager?.connection as? NETunnelProviderSession, session.status == .connected else {
          return done(Self.ok(self.state()))
        }
        self.log.notice("select: \(id.isEmpty ? "automatic" : "pinned", privacy: .public)")
        do {
          try session.sendProviderMessage(Data(TunnelMessage.select(id).text.utf8)) { data in
            let out = data.flatMap { String(data: $0, encoding: .utf8) } ?? Self.ok(self.state())
            DispatchQueue.main.async {
              self.poll()
              done(out)
            }
          }
        } catch {
          done(Self.ok(self.state()))
        }
      }
    }
  }

  // MARK: access

  /// profile.changed: the connection in use changed. Its profile goes to
  /// the extension's file when it has access; a switch to a connection
  /// without access, or none in use any more (the last removed, or it
  /// cannot be read), removes the file: it would hold another connection's
  /// credentials (the next connect writes it again after the access check).
  private func onProfile(_ data: [String: Any]) {
    let id = data["id"] as? String ?? ""
    guard let state = data["state"] as? [String: Any] else {
      TunnelConfig.remove()
      guard let m = manager, m.connection.status == .connected || m.connection.status == .connecting else { return }
      log.notice("access lost: no connection")
      stop(notice: ["code": "access_lost", "state": "", "reason": ""]) { _ in }
      return
    }
    let access = Self.access(state)
    if access != "active", let cfg = try? TunnelConfig.load(), !cfg.accessID.isEmpty, cfg.accessID != id {
      TunnelConfig.remove()
    }
    if access == "active" {
      // Keep the extension's profile fresh (nodes may have changed); only
      // if the app already handed one over. A running extension takes it
      // at once ("reload": new nodes become candidates, a node that left
      // is left).
      guard (try? TunnelConfig.load()) != nil else { return }
      work.async {
        guard self.writeConfig() else { return }
        DispatchQueue.main.async {
          guard let session = self.manager?.connection as? NETunnelProviderSession, session.status == .connected else { return }
          try? session.sendProviderMessage(Data(TunnelMessage.reload.text.utf8)) { _ in }
        }
      }
      return
    }
    TunnelConfig.setAccess(access)
    guard let m = manager, m.connection.status == .connected || m.connection.status == .connecting else { return }
    log.notice("access lost: \(access, privacy: .public)")
    let reason = (state["status"] as? [String: Any])?["reason"] as? String ?? ""
    stop(notice: ["code": "access_lost", "state": access, "reason": reason]) { _ in }
  }

  // MARK: split tunnelling

  /// A rewrite of the profile file for changed rules is under way, and
  /// another change came meanwhile (main thread).
  private var routingBusy = false
  private var routingAgain = false

  /// The rules of a connection changed. If it is the one the extension's
  /// file belongs to, the file is written again and a running extension
  /// takes it at once ("reload": vpn.update with the same servers and new
  /// rules restarts its engine in the same utun; the same profile changes
  /// nothing). Changes in a row make one rewrite, and one that comes while
  /// it runs makes another.
  private func onRouting(_ data: [String: Any]) {
    guard let cfg = try? TunnelConfig.load() else { return }  // nothing handed over yet
    let id = data["id"] as? String ?? ""
    if !id.isEmpty, !cfg.accessID.isEmpty, id != cfg.accessID { return }
    if routingBusy {
      routingAgain = true
      return
    }
    routingBusy = true
    rewriteForRules()
  }

  private func rewriteForRules() {
    routingAgain = false
    // Let a burst of events (a save, then its downloads) settle first.
    DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
      self.work.async {
        // Only while the file says "active": a file without access stays
        // as the access check left it.
        let ok = (try? TunnelConfig.load())?.access == "active" && self.writeConfig()
        DispatchQueue.main.async {
          if ok, let session = self.manager?.connection as? NETunnelProviderSession, session.status == .connected {
            self.log.notice("rules: reload")
            try? session.sendProviderMessage(Data(TunnelMessage.reload.text.utf8)) { _ in }
          }
          if self.routingAgain {
            self.rewriteForRules()
          } else {
            self.routingBusy = false
          }
        }
      }
    }
  }

  // MARK: helpers

  static func result(_ envelope: String) -> [String: Any]? {
    guard let d = envelope.data(using: .utf8), let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else { return nil }
    return o["result"] as? [String: Any]
  }

  static func errorCode(_ envelope: String) -> String? {
    guard let d = envelope.data(using: .utf8), let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else {
      return "failed"
    }
    return (o["error"] as? [String: Any])?["code"] as? String
  }

  static func access(_ profile: [String: Any]) -> String {
    (profile["status"] as? [String: Any])?["state"] as? String ?? ""
  }

  static func ok(_ result: [String: Any]) -> String { CoreHolder.ok(result) }

  static func json(_ obj: [String: Any]) -> String {
    guard let d = try? JSONSerialization.data(withJSONObject: obj), let s = String(data: d, encoding: .utf8) else { return "{}" }
    return s
  }

  static func accessDenied(_ profile: [String: Any]) -> String {
    let e: [String: Any] = ["code": "access_denied", "message": "access is \(access(profile))", "profile": profile]
    let d = try! JSONSerialization.data(withJSONObject: ["error": e])
    return String(data: d, encoding: .utf8)!
  }
}

/// "kvn/vpn": the system VPN for the UI, as on Android (VpnBridge.kt):
/// connect, disconnect, and calls to Dart: "notice" (why it stopped by
/// itself); macOS also has "state" (the current state, a vpn.state
/// envelope) and pushes "status" (state changes and counters, because the
/// engine runs in the extension, not in this process's core).
final class VpnBridge: NSObject {
  private let channel: FlutterMethodChannel

  init(messenger: FlutterBinaryMessenger) {
    channel = FlutterMethodChannel(name: "kvn/vpn", binaryMessenger: messenger)
    super.init()
    let vpn = SystemVpn.shared
    channel.setMethodCallHandler { [weak self] call, result in self?.handle(call, result) }
    vpn.onStatus = { [weak self] s in self?.channel.invokeMethod("status", arguments: s) }
    vpn.onNotice = { [weak self] n in self?.channel.invokeMethod("notice", arguments: n) }
    vpn.load()
  }

  private func handle(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
    let vpn = SystemVpn.shared
    switch call.method {
    case "connect":
      vpn.connect { result($0) }
    case "disconnect":
      vpn.disconnect { result($0) }
    case "state":
      guard vpn.available else {
        result(nil)
        return
      }
      vpn.load { result(CoreHolder.ok(vpn.state())) }
    case "select":
      // The UI stored the choice in the core (vpn.select) first.
      let id = (call.arguments as? [String: Any])?["server"] as? String ?? ""
      vpn.select(id) { result($0) }
    default:
      result(FlutterMethodNotImplemented)
    }
  }
}
