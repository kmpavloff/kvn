// Checks of macos/Shared/TunnelShared.swift that need no app, extension or
// VPN: the profile file the app writes for the packet tunnel extension and
// the messages between them (docs/M3.md, 6.7). Run: app/tool/macos_shared_test.sh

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
exit(failures == 0 ? 0 : 1)
