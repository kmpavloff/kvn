import Darwin
import Foundation
import SystemConfiguration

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

/// The resolvers of the network this Mac is on, for names that go direct
/// with split tunnelling (core vpn.start and vpn.update "direct_dns",
/// docs/M5.md 8.2 and 17.9). The extension reads them, not the app: the
/// tunnel outlives the app's window, and a new network must reach the
/// engine without it.
///
/// Read from the dynamic store of SystemConfiguration (as scutil shows
/// it), which the App Sandbox lets every app read (configd is among its
/// allowed services): the services of the network interfaces, the primary
/// one first. Never the tunnel's own resolver: services on tunnel
/// interfaces (this VPN's utun and any other VPN's) are skipped, so the
/// same reading is right before the tunnel's settings apply and after,
/// when the system may call the VPN the primary service. A service's own
/// setting (System Settings → Network → DNS, the "Setup:" entity) wins
/// over what DHCP or router advertisements gave ("State:"), as the system
/// itself does. Addresses the engine cannot use are dropped: link-local
/// IPv6 (they need a scope the engine's format has none for), the TUN's
/// own, unspecified and multicast. IPv4 first: the engine asks the first
/// address for every list (docs/M5.md, 17.1).
///
/// The system resolver of the extension (getaddrinfo) is not used for this:
/// whether a packet tunnel provider's own lookups bypass the tunnel's DNS
/// settings is not documented, and if they did not, names that go direct
/// would loop back into the engine (docs/M5.md, 10.2).
enum LocalDNS {
  /// direct_dns when no resolver is known: names that go direct are
  /// resolved through the tunnel (the connections still follow the rules).
  static let tunnel = "tunnel"

  /// What a service of the dynamic store says.
  struct Service: Equatable {
    /// InterfaceName of its IPv4 or IPv6 state ("en0"); "" when it has no
    /// address now.
    var interface = ""
    /// It has a router (a default route through it is possible).
    var router = false
    /// The resolvers it got (State:/Network/Service/<id>/DNS).
    var dns: [String] = []
    /// The resolvers set by hand for it (Setup:/Network/Service/<id>/DNS).
    var manualDNS: [String] = []
  }

  enum Reading: Equatable {
    /// The physical network's resolvers, in the order to ask them.
    case addresses([String])
    /// A network is there, but none of its resolvers can be used.
    case noDNS
    /// No physical network is up.
    case noNetwork
    /// The dynamic store cannot be read.
    case unreadable
  }

  /// direct_dns for the engine: the addresses, or ["tunnel"].
  static func forEngine(_ r: Reading) -> [String] {
    if case .addresses(let a) = r { return a }
    return [tunnel]
  }

  /// Interfaces of tunnels (this VPN's and other VPNs'), never the
  /// physical network.
  static func isTunnelInterface(_ name: String) -> Bool {
    ["utun", "ipsec", "ppp", "gif", "stf", "tun", "tap", "l2tp", "wg"].contains { name.hasPrefix($0) }
  }

  /// An address the engine can send DNS queries to past the tunnel.
  static func usable(_ address: String) -> Bool {
    let a = address.trimmingCharacters(in: .whitespaces)
    if a.isEmpty || a.contains("%") { return false }
    var v4 = in_addr()
    if inet_pton(AF_INET, a, &v4) == 1 {
      let b = withUnsafeBytes(of: v4) { Array($0) }
      if b == [0, 0, 0, 0] || b == [255, 255, 255, 255] || b[0] >= 224 { return false }  // unspecified, broadcast, multicast
      if b[0] == 172 && b[1] == 19 && b[2] == 0 && b[3] < 4 { return false }  // the TUN's /30 (172.19.0.0/30)
      return true
    }
    var v6 = in6_addr()
    guard inet_pton(AF_INET6, a, &v6) == 1 else { return false }
    let b = withUnsafeBytes(of: v6) { Array($0) }
    if b.allSatisfy({ $0 == 0 }) || b[0] == 0xff { return false }  // unspecified, multicast
    if b[0] == 0xfe && b[1] & 0xc0 == 0x80 { return false }  // link-local: needs a scope
    if b[0...7] == [0xfd, 0x6b, 0x76, 0x6e, 0, 0, 0, 0] { return false }  // the TUN's fd6b:766e::/64
    return true
  }

  /// The resolvers of the physical network: the first service, in the
  /// order primary, then the service order of the network settings, then
  /// the rest, that is on a non-tunnel interface, can route (or is
  /// primary) and has usable resolvers.
  static func choose(primary: [String], order: [String], services: [String: Service]) -> Reading {
    var ids: [String] = []
    for id in primary + order + services.keys.sorted() where !ids.contains(id) { ids.append(id) }
    var network = false
    for id in ids {
      guard let s = services[id], !s.interface.isEmpty, !isTunnelInterface(s.interface),
        s.router || primary.contains(id)
      else { continue }
      network = true
      var seen = Set<String>()
      let given = (s.manualDNS.isEmpty ? s.dns : s.manualDNS).map { $0.trimmingCharacters(in: .whitespaces) }
      let ok = given.filter { usable($0) && seen.insert($0).inserted }
      let sorted = ok.filter { !$0.contains(":") } + ok.filter { $0.contains(":") }
      if !sorted.isEmpty { return .addresses(Array(sorted.prefix(8))) }
    }
    return network ? .noDNS : .noNetwork
  }

  /// The keys read and watched.
  static let keys = ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6", "Setup:/Network/Global/IPv4"]
  static let patterns = ["State:/Network/Service/[^/]+/(IPv4|IPv6|DNS)", "Setup:/Network/Service/[^/]+/DNS"]

  /// Reads the dynamic store now.
  static func read(_ store: SCDynamicStore? = nil) -> Reading {
    guard let s = store ?? SCDynamicStoreCreate(nil, "kvn" as CFString, nil, nil),
      let all = SCDynamicStoreCopyMultiple(s, keys as CFArray, patterns as CFArray) as? [String: Any]
    else { return .unreadable }
    return parse(all)
  }

  /// The dynamic store's values (key → dictionary) as a reading.
  static func parse(_ all: [String: Any]) -> Reading {
    var services: [String: Service] = [:]
    var primary: [String] = []
    var order: [String] = []
    for (key, value) in all {
      guard let d = value as? [String: Any] else { continue }
      switch key {
      case "State:/Network/Global/IPv4", "State:/Network/Global/IPv6":
        if let p = d["PrimaryService"] as? String, !primary.contains(p) {
          if key.hasSuffix("IPv4") { primary.insert(p, at: 0) } else { primary.append(p) }
        }
        continue
      case "Setup:/Network/Global/IPv4":
        order = d["ServiceOrder"] as? [String] ?? []
        continue
      default:
        break
      }
      let parts = key.split(separator: "/").map(String.init)
      guard parts.count == 5, parts[1] == "Network", parts[2] == "Service" else { continue }
      let id = parts[3]
      var s = services[id] ?? Service()
      switch (parts[0], parts[4]) {
      case ("State:", "IPv4"), ("State:", "IPv6"):
        if let i = d["InterfaceName"] as? String, s.interface.isEmpty || parts[4] == "IPv4" { s.interface = i }
        if d["Router"] != nil { s.router = true }
      case ("State:", "DNS"):
        s.dns = d["ServerAddresses"] as? [String] ?? []
      case ("Setup:", "DNS"):
        s.manualDNS = d["ServerAddresses"] as? [String] ?? []
      default:
        continue
      }
      services[id] = s
    }
    return choose(primary: primary, order: order, services: services)
  }
}

/// Tells when the network's services or resolvers change (a new Wi-Fi, a
/// cable, wake, DNS changed in System Settings), through the dynamic
/// store's notifications on a queue. Several changes in a row come as one
/// call, `settle` after the last.
final class LocalDNSWatch {
  private var store: SCDynamicStore?
  private let queue: DispatchQueue
  private let onChange: () -> Void
  private let settle: TimeInterval
  private var pending: DispatchWorkItem?

  /// nil when the dynamic store cannot be watched.
  init?(queue: DispatchQueue, settle: TimeInterval = 1, onChange: @escaping () -> Void) {
    self.queue = queue
    self.onChange = onChange
    self.settle = settle
    var ctx = SCDynamicStoreContext(
      version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)
    guard
      let s = SCDynamicStoreCreate(
        nil, "kvn-tunnel" as CFString,
        { _, _, info in
          guard let info else { return }
          Unmanaged<LocalDNSWatch>.fromOpaque(info).takeUnretainedValue().changed()
        }, &ctx),
      SCDynamicStoreSetNotificationKeys(s, LocalDNS.keys as CFArray, LocalDNS.patterns as CFArray),
      SCDynamicStoreSetDispatchQueue(s, queue)
    else { return nil }
    store = s
  }

  /// Reads with the watched store (no new connection to configd).
  func read() -> LocalDNS.Reading { LocalDNS.read(store) }

  /// Stops the notifications; call before letting go of the watch.
  func cancel() {
    pending?.cancel()
    pending = nil
    if let s = store { SCDynamicStoreSetDispatchQueue(s, nil) }
    store = nil
  }

  deinit { cancel() }

  private func changed() {
    // On the queue (SCDynamicStoreSetDispatchQueue).
    pending?.cancel()
    let w = DispatchWorkItem { [weak self] in
      guard let self, self.store != nil else { return }
      self.pending = nil
      self.onChange()
    }
    pending = w
    queue.asyncAfter(deadline: .now() + settle, execute: w)
  }
}
