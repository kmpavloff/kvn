import Darwin
import Foundation
import KvnTunnel
import NetworkExtension
import os

/// The system VPN's packet tunnel (docs/M2.md, 7.2): an app extension that
/// gets a utun interface from the system and hands its file descriptor to
/// the engine (kvntunnel, vpn.start mode "tun"). Only the engine runs here:
/// no admin code, no device key, no network calls of its own besides the
/// engine's. The app checks access and refreshes the profile; this process
/// only refuses to start when the app's last known state is not "active".
///
/// The utun descriptor is found among the process's descriptors (a kernel
/// control socket of com.apple.net.utun_control) instead of moving packets
/// through packetFlow: xray's TUN inbound on Darwin reads and writes the
/// utun framing itself when given a descriptor (xray.tun.fd, the iOS path
/// of proxy/tun), so packets are not copied through Swift. packetFlow is
/// never touched, so nothing else reads the descriptor.
///
/// Settings (differences from Android are explained in docs/M2.md, 7.2):
/// - IPv4: all of it (default route), except the nodes' own addresses.
/// - IPv6: an address and the default route too, so IPv6 cannot go past
///   the tunnel; the node has no IPv6, so those connections fail there.
/// - DNS: the system resolver for every domain is an address in the TUN's
///   own /30, which the engine answers (port 53 hijack, DoH through the
///   tunnel). The /30 is a connected route, so another VPN's routes cannot
///   take these queries away.
/// - The engine's own sockets (to the node) bypass the tunnel: the system
///   does not route a packet tunnel provider's traffic into its tunnel.
///
/// Split tunnelling (docs/M5.md, 10.2 and 17.9): the profile carries the
/// compiled rules (device and network) and the engine splits inside xray:
/// its direct outbound and the queries to the local network's resolvers
/// are sockets of this process, like the connection to the node, so they
/// leave through the physical network the same way (no binding, no socket
/// options). The local resolvers (direct_dns) are read from the dynamic
/// store (LocalDNS) before the tunnel's settings apply, and again whenever
/// the network's services change (LocalDNSWatch: Wi-Fi, cable, wake, DNS
/// set by hand) or the Mac wakes; a new reading goes to the engine as
/// vpn.update. None readable: names are resolved through the tunnel.
/// Changed rules come as "reload" with the profile file (vpn.update: the
/// engine restarts in the same utun, the system sees no change).
///
/// Servers (docs/M3.md, 6.7): the engine runs one server of the profile;
/// kvntunnel's host checks the link through it and, in automatic mode,
/// moves to another server that answers, on the same utun descriptor
/// (the engine duplicates it; nothing here changes). The app passes the
/// chosen mode and the last working server in the profile file, a manual
/// choice as a "select" message and a changed profile as "reload"
/// (TunnelMessage). The nodes' addresses stay outside the tunnel; a node
/// new to the profile gets its excluded route before the engine may move
/// to it.
///
/// Logs: lifecycle steps and error codes only; no addresses, names or
/// profile data.
final class PacketTunnelProvider: NEPacketTunnelProvider {
  private let log = Logger(subsystem: TunnelShared.logSubsystem, category: "tunnel")
  private let queue = DispatchQueue(label: "ru.fourqube.kvn.app.tunnel")
  private var tunnel: KvntunnelTunnel?  // queue only
  /// Hosts whose addresses the current network settings exclude from the
  /// tunnel (lowercased). Queue only.
  private var excluded = Set<String>()
  /// The local resolvers the engine has (direct_dns), and the watch that
  /// follows the network. Queue only.
  private var directDNS: [String] = []
  private var dnsWatch: LocalDNSWatch?

  /// Soft limit of the Go heap (engine MemoryLimitMB) without routing
  /// rules: iOS gives a packet tunnel about 50 MB in all; macOS is laxer,
  /// but the code is shared. The engine adds an allowance for the rules of
  /// the profile at each start (docs/M5.md, 17.9).
  private static let memoryLimitMB = 30

  override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
    let origin = options?["kvn.origin"] as? String ?? "system"
    log.notice("start: \(origin, privacy: .public)")
    queue.async { self.start(completionHandler) }
  }

  private func start(_ done: @escaping (Error?) -> Void) {
    let cfg: TunnelConfig
    do {
      cfg = try TunnelConfig.load()
    } catch {
      return fail("not_enrolled", "no profile from the app (\(error))", done)
    }
    if cfg.access != "active" {
      return fail("access_denied", "access is \(cfg.access)", done)
    }
    let hosts = cfg.serverHosts
    guard !hosts.isEmpty else { return fail("no_profile", "the profile has no servers", done) }
    // The physical network's resolvers, before this tunnel becomes a
    // service of the system (the reading skips tunnels anyway).
    let reading = LocalDNS.read()
    directDNS = LocalDNS.forEngine(reading)
    logDNS("start", reading)
    let settings = networkSettings(hosts)
    setTunnelNetworkSettings(settings) { error in
      self.queue.async {
        if let error {
          return self.fail("vpn_establish_failed", "network settings: \((error as NSError).code)", done)
        }
        self.excluded = Set(hosts.map { $0.lowercased() })
        self.startEngine(cfg, done)
      }
    }
  }

  /// The tunnel's network settings with the given nodes' addresses
  /// excluded from it.
  private func networkSettings(_ hosts: [String]) -> NEPacketTunnelNetworkSettings {
    // The nodes' addresses stay outside the tunnel: the app reaches the
    // node directly (access checks work even when this tunnel is dead).
    var excluded4: [NEIPv4Route] = []
    var excluded6: [NEIPv6Route] = []
    var remote: String?
    for host in hosts {
      for ip in Self.resolve(host) {
        if remote == nil, host == hosts.first { remote = ip }
        if ip.contains(":") {
          if ip != "::1" { excluded6.append(NEIPv6Route(destinationAddress: ip, networkPrefixLength: 128)) }
        } else if !ip.hasPrefix("127.") {
          excluded4.append(NEIPv4Route(destinationAddress: ip, subnetMask: "255.255.255.255"))
        }
      }
    }
    #if DEBUG
      // Tests only (app/tool/macos_vpn_check.sh): destinations the test node
      // reaches the Internet through. The node runs in Docker on this Mac,
      // so its own traffic would otherwise loop through this tunnel.
      let proto = protocolConfiguration as? NETunnelProviderProtocol
      for cidr in proto?.providerConfiguration?["test_excluded_routes"] as? [String] ?? [] {
        let parts = cidr.split(separator: "/")
        if parts.count == 2, let bits = Int(parts[1]), bits >= 0, bits <= 32, !parts[0].contains(":") {
          excluded4.append(NEIPv4Route(destinationAddress: String(parts[0]), subnetMask: Self.mask4(bits)))
        }
      }
    #endif

    // The server address the system shows: an IP literal.
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remote ?? hosts.first ?? "127.0.0.1")
    let v4 = NEIPv4Settings(addresses: [TunnelShared.tunAddress4], subnetMasks: [TunnelShared.tunMask4])
    v4.includedRoutes = [NEIPv4Route.default()]
    v4.excludedRoutes = excluded4
    settings.ipv4Settings = v4
    let v6 = NEIPv6Settings(addresses: [TunnelShared.tunAddress6], networkPrefixLengths: [NSNumber(value: TunnelShared.tunPrefix6)])
    v6.includedRoutes = [NEIPv6Route.default()]
    v6.excludedRoutes = excluded6
    settings.ipv6Settings = v6
    let dns = NEDNSSettings(servers: [TunnelShared.tunDNS])
    dns.matchDomains = [""]  // every domain
    settings.dnsSettings = dns
    settings.mtu = NSNumber(value: TunnelShared.mtu)
    return settings
  }

  private func startEngine(_ cfg: TunnelConfig, _ done: @escaping (Error?) -> Void) {
    guard let fd = Self.utunDescriptor() else {
      return fail("vpn_establish_failed", "no utun descriptor", done)
    }
    guard let t = KvntunnelNewTunnel(nil) else { return fail("failed", "no engine", done) }
    var req: [String: Any] = [
      "mode": "tun", "tun_fd": fd, "mtu": TunnelShared.mtu, "profile": cfg.profile,
      "memory_limit_mb": Self.memoryLimitMB, "stats_interval_sec": -1,
      // DNS over TLS to the TUN's resolver is refused at once (macOS does
      // not try it; harmless, and the same as Android), and the names
      // that go direct are resolved by the local network's resolvers.
      "tun_dns": TunnelShared.tunDNS, "direct_dns": directDNS,
    ]
    // The app's choice: a pinned server (if the profile still has it) or
    // automatic, starting with the last working server.
    let ids = (cfg.profile["servers"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    req["server"] = ids.contains(cfg.server) ? cfg.server : ""
    if ids.contains(cfg.prefer) { req["prefer"] = cfg.prefer }
    guard let reqData = try? JSONSerialization.data(withJSONObject: req),
      let reqJSON = String(data: reqData, encoding: .utf8)
    else { return fail("failed", "bad request", done) }
    let out = t.call("vpn.start", requestJSON: reqJSON)
    if let err = Self.errorOf(out) {
      t.close()
      return fail(err.code, err.message, done)
    }
    tunnel = t
    log.notice("running")
    dnsWatch = LocalDNSWatch(queue: queue) { [weak self] in self?.recheckDNS("network") }
    if dnsWatch == nil { log.error("local dns: cannot watch the network") }
    done(nil)
  }

  /// Reads the local network's resolvers again and gives the engine new
  /// ones (vpn.update; it restarts in the same utun when the profile has
  /// split rules). No network at the moment: the engine keeps what it
  /// has until one comes. Queue only.
  private func recheckDNS(_ why: String) {
    guard let t = tunnel else { return }
    let reading = dnsWatch?.read() ?? LocalDNS.read()
    if reading == .noNetwork { return }
    let dd = LocalDNS.forEngine(reading)
    if dd == directDNS { return }
    logDNS(why, reading)
    if let err = Self.errorOf(t.call("vpn.update", requestJSON: Self.json(["direct_dns": dd]))) {
      log.error("local dns: vpn.update \(err.code, privacy: .public)")
      return
    }
    directDNS = dd
  }

  /// Counts only: the resolvers' addresses are the local network's.
  private func logDNS(_ why: String, _ r: LocalDNS.Reading) {
    switch r {
    case .addresses(let a): log.notice("local dns (\(why, privacy: .public)): \(a.count, privacy: .public) addresses")
    case .noDNS: log.notice("local dns (\(why, privacy: .public)): none usable, names through the tunnel")
    case .noNetwork: log.notice("local dns (\(why, privacy: .public)): no network, names through the tunnel")
    case .unreadable: log.error("local dns (\(why, privacy: .public)): unreadable, names through the tunnel")
    }
  }

  override func wake() {
    queue.async { self.recheckDNS("wake") }
  }

  override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
    log.notice("stop: reason \(reason.rawValue, privacy: .public)")
    queue.async {
      self.dnsWatch?.cancel()
      self.dnsWatch = nil
      if let t = self.tunnel {
        _ = t.call("vpn.stop", requestJSON: "{}")
        t.close()
        self.tunnel = nil
      }
      completionHandler()
    }
  }

  /// Messages from the app (TunnelMessage): "state" → the engine's
  /// vpn.state envelope (state, counters, link, server); "select:<id>" →
  /// vpn.select; "reload" → the profile file again (vpn.update).
  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
    let msg = TunnelMessage(String(data: messageData, encoding: .utf8) ?? "")
    queue.async {
      let reply: (String) -> Void = { out in completionHandler?(out.data(using: .utf8)) }
      guard let t = self.tunnel, let msg else {
        reply(#"{"result":{"state":"stopped"}}"#)
        return
      }
      switch msg {
      case .state:
        reply(t.call("vpn.state", requestJSON: "{}"))
      case .select(let id):
        self.log.notice("select: \(id.isEmpty ? "automatic" : "pinned", privacy: .public)")
        reply(t.call("vpn.select", requestJSON: Self.json(["server": id])))
      case .reload:
        self.reload(t, reply)
      }
    }
  }

  /// Takes the profile the app wrote (it changed: nodes came or went, or
  /// the split tunnelling rules: then the engine restarts in the same utun
  /// and nothing else happens).
  /// A node new to the profile first gets its address excluded from the
  /// tunnel (new network settings), then the engine gets the profile and
  /// may move to it. Queue only.
  private func reload(_ t: KvntunnelTunnel, _ reply: @escaping (String) -> Void) {
    log.notice("reload")
    guard let cfg = try? TunnelConfig.load(), cfg.access == "active" else {
      // No access: the app stops the tunnel.
      return reply(t.call("vpn.state", requestJSON: "{}"))
    }
    let update = {
      reply(t.call("vpn.update", requestJSON: Self.json(["profile": cfg.profile])))
    }
    let hosts = cfg.serverHosts
    if uncoveredHosts(hosts, excluded: excluded).isEmpty { return update() }
    // Keep the old exclusions too: the engine may still run a node that
    // is leaving the profile until vpn.update moves it.
    var all = hosts
    for h in excluded where !hosts.contains(where: { $0.lowercased() == h }) { all.append(h) }
    log.notice("reload: new node, network settings again")
    setTunnelNetworkSettings(networkSettings(all)) { error in
      self.queue.async {
        if let error {
          // The engine keeps the old profile; the next reload tries again.
          self.log.error("reload: network settings \((error as NSError).code, privacy: .public)")
          return reply(t.call("vpn.state", requestJSON: "{}"))
        }
        self.excluded = Set(all.map { $0.lowercased() })
        update()
      }
    }
  }

  private static func json(_ obj: [String: Any]) -> String {
    guard let d = try? JSONSerialization.data(withJSONObject: obj), let s = String(data: d, encoding: .utf8) else { return "{}" }
    return s
  }

  private func fail(_ code: String, _ message: String, _ done: (Error?) -> Void) {
    log.error("start failed: \(code, privacy: .public)")
    done(NSError(domain: "ru.fourqube.kvn.tunnel", code: 1, userInfo: [NSLocalizedDescriptionKey: "\(code): \(message)"]))
  }

  private static func errorOf(_ envelope: String) -> (code: String, message: String)? {
    guard let data = envelope.data(using: .utf8),
      let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else { return ("failed", "bad engine response") }
    guard let e = obj["error"] as? [String: Any] else { return nil }
    return (e["code"] as? String ?? "failed", e["message"] as? String ?? "")
  }

  /// The descriptor of this process's utun interface: a kernel control
  /// socket connected to com.apple.net.utun_control (its control ID, from
  /// CTLIOCGINFO, matches the peer address) whose UTUN_OPT_IFNAME answers
  /// "utunN". Public syscalls and raw struct layouts only (sockaddr_ctl,
  /// ctl_info are not in the iOS SDK), so the same works in an iOS
  /// extension.
  static func utunDescriptor() -> Int32? {
    let sysprotoControl: Int32 = 2  // SYSPROTO_CONTROL
    let utunOptIfname: Int32 = 2  // UTUN_OPT_IFNAME
    let ctlID = utunControlID()
    for fd: Int32 in 0...1024 {
      var addr = sockaddr_storage()
      var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
      let ok = withUnsafeMutablePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(fd, $0, &len) == 0 }
      }
      guard ok, Int32(addr.ss_family) == AF_SYSTEM else { continue }
      if let ctlID {
        // sockaddr_ctl: sc_len, sc_family (1 byte each), ss_sysaddr (2), sc_id (4), ...
        let scID = withUnsafeBytes(of: &addr) { $0.load(fromByteOffset: 4, as: UInt32.self) }
        if scID != ctlID { continue }
      }
      var ifname = [CChar](repeating: 0, count: Int(IFNAMSIZ))
      var nameLen = socklen_t(ifname.count)
      if getsockopt(fd, sysprotoControl, utunOptIfname, &ifname, &nameLen) == 0,
        String(cString: ifname).hasPrefix("utun")
      {
        return fd
      }
    }
    return nil
  }

  /// The kernel control ID of com.apple.net.utun_control (CTLIOCGINFO;
  /// struct ctl_info is u_int32_t ctl_id + char ctl_name[96]).
  static func utunControlID() -> UInt32? {
    let ctliocginfo: UInt = 0xc064_4e03
    var info = [UInt8](repeating: 0, count: 100)
    let name = Array("com.apple.net.utun_control".utf8)
    info.replaceSubrange(4..<(4 + name.count), with: name)
    let probe = socket(PF_SYSTEM, SOCK_DGRAM, 2 /* SYSPROTO_CONTROL */)
    if probe < 0 { return nil }
    defer { close(probe) }
    guard info.withUnsafeMutableBytes({ ioctl(probe, ctliocginfo, $0.baseAddress!) }) == 0 else { return nil }
    return info.withUnsafeBytes { $0.load(as: UInt32.self) }
  }

  /// IP addresses of a host (an IP literal is returned as is). The lookup
  /// runs before the tunnel's settings apply and bypasses the tunnel anyway.
  static func resolve(_ host: String) -> [String] {
    var hints = addrinfo(
      ai_flags: AI_ADDRCONFIG, ai_family: AF_UNSPEC, ai_socktype: SOCK_STREAM, ai_protocol: 0,
      ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil)
    var res: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return [] }
    defer { freeaddrinfo(first) }
    var out: [String] = []
    var p: UnsafeMutablePointer<addrinfo>? = first
    while let ai = p {
      var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
      if getnameinfo(ai.pointee.ai_addr, ai.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
        let s = String(cString: buf)
        if !out.contains(s) { out.append(s) }
      }
      p = ai.pointee.ai_next
    }
    return out
  }

  static func mask4(_ bits: Int) -> String {
    let m: UInt32 = bits == 0 ? 0 : UInt32.max << (32 - UInt32(bits))
    return "\(m >> 24 & 255).\(m >> 16 & 255).\(m >> 8 & 255).\(m & 255)"
  }
}
