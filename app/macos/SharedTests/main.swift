// Checks of macos/Shared/TunnelShared.swift that need no app, extension or
// VPN: the profile file the app writes for the packet tunnel extension and
// the messages between them (docs/M3.md, 6.7), the reading of the local
// network's resolvers (docs/M5.md, 17.9). Run: app/tool/macos_shared_test.sh

import Foundation

var failures = 0
func check(_ ok: Bool, _ what: String) {
  if !ok { failures += 1; print("FAIL: \(what)") } else { print("ok: \(what)") }
}

check(TunnelMessage("state") == .state, "parse state")
check(TunnelMessage("reload") == .reload, "parse reload")
check(TunnelMessage("select:vless:abc") == .select("vless:abc"), "parse select pinned")
check(TunnelMessage("select:") == .select(""), "parse select automatic")
check(TunnelMessage("bogus") == nil, "unknown message")
check(TunnelMessage.select("vless:x").text == "select:vless:x", "select text")
check(uncoveredHosts(["a.example", "B.example", "b.example"], excluded: ["a.example"]) == ["B.example"], "uncovered hosts")
check(uncoveredHosts(["10.0.2.2"], excluded: ["10.0.2.2"]).isEmpty, "covered host")

let dir = FileManager.default.temporaryDirectory.appendingPathComponent("tc-\(UUID().uuidString)")
try! FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
let url = dir.appendingPathComponent("tunnel-config.json")
let profile: [String: Any] = ["version": 1, "servers": [["id": "vless:n1", "vless": ["address": "10.0.2.2"]], ["id": "vless:n2", "vless": ["address": "h.example"]]]]
var cfg = TunnelConfig(profile: profile, access: "active", server: "vless:n2", accessID: "a-000000000001")
cfg.prefer = cfg.firstServerID
try! cfg.save(to: url)
let back = try! TunnelConfig.load(from: url)
check(
  back.server == "vless:n2" && back.prefer == "vless:n1" && back.access == "active" && back.accessID == "a-000000000001",
  "config round trip")
check(back.serverHosts == ["10.0.2.2", "h.example"], "server hosts")
let attrs = try! FileManager.default.attributesOfItem(atPath: url.path)
check((attrs[.posixPermissions] as? Int) == 0o600, "config mode 0600")
// A file of an older app (no server/prefer): automatic.
try! JSONSerialization.data(withJSONObject: ["version": 1, "profile": profile, "access": "active"]).write(to: url)
let old = try! TunnelConfig.load(from: url)
check(old.server == "" && old.prefer == "" && old.accessID == "", "older file is automatic, of no known connection")

// The local network's resolvers for direct names (LocalDNS, docs/M5.md 17.9).
check(LocalDNS.usable("192.0.2.53") && LocalDNS.usable("2001:db8::53") && LocalDNS.usable("127.0.0.1"), "usable addresses")
check(
  !LocalDNS.usable("172.19.0.2") && !LocalDNS.usable("fd6b:766e::53") && !LocalDNS.usable("fe80::1")
    && !LocalDNS.usable("fe80::1%en0") && !LocalDNS.usable("0.0.0.0") && !LocalDNS.usable("::")
    && !LocalDNS.usable("224.0.0.251") && !LocalDNS.usable("ff02::fb") && !LocalDNS.usable("dns.example"),
  "unusable addresses: the TUN's, link-local, unspecified, multicast, names")
let wifi = LocalDNS.Service(interface: "en0", router: true, dns: ["2001:db8::1", "192.0.2.1", "fe80::1%en0", "192.0.2.1"])
let vpn = LocalDNS.Service(interface: "utun4", router: true, dns: ["172.19.0.2"])
let other = LocalDNS.Service(interface: "utun7", router: true, dns: ["198.51.100.53"])
let ether = LocalDNS.Service(interface: "en7", router: true, dns: ["192.0.2.99"])
check(
  LocalDNS.choose(primary: ["W"], order: [], services: ["W": wifi, "V": vpn]) == .addresses(["192.0.2.1", "2001:db8::1"]),
  "primary physical service: IPv4 first, no duplicates, no link-local")
check(
  LocalDNS.choose(primary: ["V"], order: ["X", "W"], services: ["W": wifi, "V": vpn, "X": other]) == .addresses(["192.0.2.1", "2001:db8::1"]),
  "the VPN is primary: the physical service, never a tunnel's resolver")
check(
  LocalDNS.choose(primary: ["V"], order: ["E", "W"], services: ["W": wifi, "V": vpn, "E": ether]) == .addresses(["192.0.2.99"]),
  "service order of the network settings")
var manual = wifi
manual.manualDNS = ["198.51.100.1"]
check(LocalDNS.choose(primary: ["W"], order: [], services: ["W": manual]) == .addresses(["198.51.100.1"]), "a DNS set by hand wins")
let v6only = LocalDNS.Service(interface: "en0", router: true, dns: ["fe80::1", "2001:db8:64::53"])
check(LocalDNS.choose(primary: ["W"], order: [], services: ["W": v6only]) == .addresses(["2001:db8:64::53"]), "IPv6-only network")
let linkLocalOnly = LocalDNS.Service(interface: "en0", router: true, dns: ["fe80::1%en0"])
check(LocalDNS.choose(primary: ["W"], order: [], services: ["W": linkLocalOnly, "V": vpn]) == .noDNS, "no usable resolver")
check(LocalDNS.choose(primary: ["V"], order: [], services: ["V": vpn]) == .noNetwork, "only tunnels: no network")
let noAddress = LocalDNS.Service(interface: "", router: false, dns: [], manualDNS: ["192.0.2.7"])
check(LocalDNS.choose(primary: [], order: ["S"], services: ["S": noAddress]) == .noNetwork, "a configured service that is not up")
check(LocalDNS.forEngine(.addresses(["192.0.2.1"])) == ["192.0.2.1"] && LocalDNS.forEngine(.noDNS) == ["tunnel"]
  && LocalDNS.forEngine(.unreadable) == ["tunnel"], "direct_dns for the engine")
let store: [String: Any] = [
  "State:/Network/Global/IPv4": ["PrimaryService": "V", "PrimaryInterface": "utun4"],
  "Setup:/Network/Global/IPv4": ["ServiceOrder": ["W"]],
  "State:/Network/Service/V/IPv4": ["InterfaceName": "utun4", "Router": "172.19.0.1"],
  "State:/Network/Service/V/DNS": ["ServerAddresses": ["172.19.0.2"]],
  "State:/Network/Service/W/IPv4": ["InterfaceName": "en0", "Router": "192.0.2.254"],
  "State:/Network/Service/W/DNS": ["ServerAddresses": ["192.0.2.1"]],
  "Setup:/Network/Service/W/DNS": ["ServerAddresses": ["198.51.100.1"]],
  "Setup:/Network/Service/Z/DNS": ["ServerAddresses": ["192.0.2.77"]],
]
check(LocalDNS.parse(store) == .addresses(["198.51.100.1"]), "dynamic store keys parsed")
// This Mac's own store, read the way the extension reads it (counts only).
switch LocalDNS.read() {
case .addresses(let a): print("info: this Mac's network: \(a.count) resolver address(es)")
case let r: print("info: this Mac's network: \(r)")
}
let watchQueue = DispatchQueue(label: "watch")
let watch = LocalDNSWatch(queue: watchQueue) {}
check(watch != nil, "the dynamic store can be watched")
watchQueue.sync { watch?.cancel() }

exit(failures == 0 ? 0 : 1)
