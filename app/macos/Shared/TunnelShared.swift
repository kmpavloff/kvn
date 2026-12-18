import Darwin
import Foundation

/// What the app and its packet tunnel extension share (docs/M2.md, 7.2):
/// the App Group, and the file in its container through which the app
/// hands the extension the engine profile and the last access state.
///
/// The file holds the device's VLESS credentials (the engine profile: no
/// device key, no cluster records). It lives in the App Group container
/// (~/Library/Group Containers/<group>/, owned by the user, mode 0600), not
/// in the VPN configuration's providerConfiguration: the system keeps that
/// in /Library/Preferences/com.apple.networkextension.plist, which is
/// readable by every local user.
///
/// Unlike the core's files in the app's container (sealed with the storage
/// key since storage format 2), this file is in the clear: the extension
/// has no storage key. The key is a keychain item of the app (file-based
/// keychain, access bound to the app's signature); sharing it would need a
/// keychain access group (keychain-access-groups entitlement and a
/// provisioning profile), which the build does not have, and a key handed
/// over at start would be missing when the system starts the tunnel
/// without the app. docs/M2.md, section 5, states the residual risk.
enum TunnelShared {
  /// Info.plist keys, filled from build settings (Configs/Identity.xcconfig).
  static let appGroupKey = "KvnAppGroup"
  static let tunnelBundleKey = "KvnTunnelBundleID"

  static let configName = "tunnel-config.json"

  /// Log subsystem of both processes.
  static let logSubsystem = "ru.fourqube.kvn.app"

  /// The TUN's own addresses and DNS server; the routes are set by the
  /// extension (PacketTunnelProvider).
  static let tunAddress4 = "172.19.0.1"
  static let tunMask4 = "255.255.255.252"
  static let tunDNS = "172.19.0.2"
  static let tunAddress6 = "fd6b:766e::1"
  static let tunPrefix6 = 64
  static let mtu = 1500

  /// The App Group ID ($(TeamIdentifierPrefix)ru.fourqube.kvn.app); empty
  /// in builds without a team (ad-hoc signing), which have no group.
  static var appGroup: String {
    let g = Bundle.main.object(forInfoDictionaryKey: appGroupKey) as? String ?? ""
    // Without a team the prefix is empty and the ID has no team part.
    return g.contains(".") && !g.hasPrefix(".") && !g.contains("$(") ? g : ""
  }

  /// The group container; nil without the App Group entitlement.
  static func directory() -> URL? {
    let g = appGroup
    if g.isEmpty { return nil }
    return FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: g)
  }

  static func configURL() -> URL? { directory()?.appendingPathComponent(configName) }

  /// True when the system would send traffic to the Internet past the
  /// tunnel: the source address it picks for an IPv4 or IPv6 destination
  /// is not the TUN's (another VPN's more specific routes, say). A UDP
  /// connect sends nothing.
  static func routesOverridden() -> Bool {
    func source(_ family: Int32, _ dest: String) -> String? {
      let fd = socket(family, SOCK_DGRAM, 0)
      if fd < 0 { return nil }
      defer { close(fd) }
      var ss = sockaddr_storage()
      var len: socklen_t
      if family == AF_INET {
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = in_port_t(53).bigEndian
        inet_pton(AF_INET, dest, &a.sin_addr)
        len = socklen_t(a.sin_len)
        withUnsafeBytes(of: a) { src in withUnsafeMutableBytes(of: &ss) { $0.copyMemory(from: src) } }
      } else {
        var a = sockaddr_in6()
        a.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        a.sin6_family = sa_family_t(AF_INET6)
        a.sin6_port = in_port_t(53).bigEndian
        inet_pton(AF_INET6, dest, &a.sin6_addr)
        len = socklen_t(a.sin6_len)
        withUnsafeBytes(of: a) { src in withUnsafeMutableBytes(of: &ss) { $0.copyMemory(from: src) } }
      }
      let ok = withUnsafePointer(to: &ss) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, len) == 0 } }
      if !ok { return nil }
      var out = sockaddr_storage()
      var outLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
      let got = withUnsafeMutablePointer(to: &out) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &outLen) == 0 }
      }
      if !got { return nil }
      var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
      let r = withUnsafePointer(to: &out) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
          getnameinfo($0, outLen, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST)
        }
      }
      return r == 0 ? String(cString: host) : nil
    }
    // Documentation addresses: never real hosts, and nothing is sent.
    if let s4 = source(AF_INET, "192.0.2.1"), s4 != tunAddress4 { return true }
    if let s6 = source(AF_INET6, "2001:db8::1"), s6 != tunAddress6 { return true }
    return false
  }
}

/// The file the app writes for the extension (TunnelShared.configName).
struct TunnelConfig {
  static let version = 1

  /// The engine profile (core vpn.config "profile"): a JSON object.
  var profile: [String: Any]
  /// The last access state the app knows (profile.state "status.state"):
  /// the extension starts only when it is "active".
  var access: String
  /// The chosen server (core vpn.servers "pinned"): "" for automatic
  /// choice, else a profile server ID to pin (vpn.start "server").
  var server: String = ""
  /// The server to try first in automatic mode: the last working one,
  /// the first of the core's profile (vpn.start "prefer").
  var prefer: String = ""
  /// The app's connection this profile belongs to (core profile.list
  /// "active"); the extension does not use it.
  var accessID: String = ""

  enum LoadError: Error {
    case noContainer, missing, damaged
  }

  static func load() throws -> TunnelConfig {
    guard let url = TunnelShared.configURL() else { throw LoadError.noContainer }
    return try load(from: url)
  }

  static func load(from url: URL) throws -> TunnelConfig {
    guard let data = try? Data(contentsOf: url) else { throw LoadError.missing }
    guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
      obj["version"] as? Int == version,
      let profile = obj["profile"] as? [String: Any]
    else { throw LoadError.damaged }
    return TunnelConfig(
      profile: profile, access: obj["access"] as? String ?? "", server: obj["server"] as? String ?? "",
      prefer: obj["prefer"] as? String ?? "", accessID: obj["access_id"] as? String ?? "")
  }

  /// Writes the file atomically, readable by the user only.
  func save() throws {
    guard let url = TunnelShared.configURL() else { throw LoadError.noContainer }
    try save(to: url)
  }

  func save(to url: URL) throws {
    let data = try JSONSerialization.data(withJSONObject: [
      "version": Self.version, "profile": profile, "access": access, "server": server, "prefer": prefer,
      "access_id": accessID,
    ])
    let tmp = url.deletingLastPathComponent().appendingPathComponent(".\(TunnelShared.configName).tmp")
    _ = try? FileManager.default.removeItem(at: tmp)
    guard FileManager.default.createFile(atPath: tmp.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
      throw LoadError.damaged
    }
    if rename(tmp.path, url.path) != 0 {
      _ = try? FileManager.default.removeItem(at: tmp)
      throw LoadError.damaged
    }
  }

  /// Deletes the file (nothing to do when there is none).
  static func remove() {
    guard let url = TunnelShared.configURL() else { return }
    _ = try? FileManager.default.removeItem(at: url)
  }

  /// Updates only the access state of an existing file (nothing to do
  /// when there is none).
  static func setAccess(_ access: String) {
    guard var cfg = try? load(), cfg.access != access else { return }
    cfg.access = access
    try? cfg.save()
  }

  /// Hosts of the profile's servers (IP literals or names).
  var serverHosts: [String] {
    let servers = profile["servers"] as? [[String: Any]] ?? []
    return servers.compactMap { ($0["vless"] as? [String: Any])?["address"] as? String }.filter { !$0.isEmpty }
  }

  /// The ID of the profile's first server (the core puts the last working
  /// one first), or "".
  var firstServerID: String {
    ((profile["servers"] as? [[String: Any]])?.first?["id"] as? String) ?? ""
  }
}

/// Messages from the app to the extension (sendProviderMessage), as
/// UTF-8 text (docs/M3.md, 6.7):
/// - "state": the engine's vpn.state envelope (state, counters, link,
///   server);
/// - "select:<server ID>" ("select:" for automatic): vpn.select, answered
///   with its envelope;
/// - "reload": the app wrote a changed profile; the extension takes it
///   (vpn.update), first widening the routes it keeps outside the tunnel
///   if the profile gained a node.
enum TunnelMessage: Equatable {
  case state
  case select(String)
  case reload

  init?(_ text: String) {
    switch text {
    case "state": self = .state
    case "reload": self = .reload
    default:
      guard text.hasPrefix("select:") else { return nil }
      self = .select(String(text.dropFirst("select:".count)))
    }
  }

  var text: String {
    switch self {
    case .state: return "state"
    case .reload: return "reload"
    case .select(let id): return "select:" + id
    }
  }
}

/// The hosts of a new profile that the tunnel's excluded routes do not
/// cover yet (names compared as given, case-insensitively): when any,
/// the extension applies new network settings before the engine may move
/// to such a node.
func uncoveredHosts(_ hosts: [String], excluded: Set<String>) -> [String] {
  var seen = Set<String>()
  return hosts.filter { h in
    let k = h.lowercased()
    return !excluded.contains(k) && seen.insert(k).inserted
  }
}
