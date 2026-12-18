// Typed views of the core's responses (docs/CORE-API.md, section 5).
// Only what the UI draws; unknown fields are ignored.

import 'errors.dart';

DateTime? _time(Object? v) => v is String && v.isNotEmpty ? DateTime.tryParse(v) : null;
int _int(Object? v) => v is num ? v.toInt() : 0;
String _str(Object? v) => v is String ? v : '';
List<Map<String, dynamic>> _list(Object? v) =>
    v is List ? v.whereType<Map>().map((m) => m.cast<String, dynamic>()).toList() : const [];

/// `core.version`.
class CoreVersion {
  CoreVersion.fromJson(Map<String, dynamic> j)
    : version = _str(j['version']),
      xrayCore = _str(j['xray_core']),
      xrayNode = _str(j['xray_node']),
      api = _int(j['api']);

  final String version;
  final String xrayCore;
  final String xrayNode;
  final int api;
}

/// `cluster.state` / `cluster.create`.
class ClusterState {
  ClusterState.fromJson(Map<String, dynamic> j)
    : initialized = j['initialized'] == true,
      name = _str(j['name']),
      id = _str(j['id']),
      root = j['root'] == true,
      ssh = j['ssh'] == true,
      servers = _int(j['servers']),
      clients = _int(j['clients']),
      devices = _int(j['devices']),
      adminKey = _str(j['admin_key']),
      recovery = j['recovery'] is Map ? RecoveryState.fromJson((j['recovery'] as Map).cast<String, dynamic>()) : null,
      join = j['join'] is Map ? JoinState.fromJson((j['join'] as Map).cast<String, dynamic>()) : null;

  final bool initialized;
  final String name;
  final String id;
  final bool root;

  /// This app can log in to servers over SSH: the main device, a
  /// co-owner; not a helper (server.add, server.upgrade, cluster.takeover
  /// answer `no_ssh_key`).
  final bool ssh;

  /// Servers of this app plus the other live nodes of the records.
  final int servers;
  final int clients;
  final int devices;

  /// This app's admin key ID.
  final String adminKey;

  /// Set when this app made the cluster by a root recovery: it can move
  /// more servers of the old cluster to the same root.
  final RecoveryState? recovery;

  /// Set while this app joins a network as a second admin device
  /// (admin.join; no cluster yet).
  final JoinState? join;
}

/// `cluster.state` `join` and the answer of `admin.join`: a pending join
/// as a second admin device. [request] is the `kvn://r/` link for the
/// main device: shown as a QR and shared, never logged.
class JoinState {
  JoinState.fromJson(Map<String, dynamic> j)
    : clusterId = _str(j['cluster_id']),
      clusterName = _str(j['cluster_name']),
      name = _str(j['name']),
      platform = _str(j['platform']),
      request = _str(j['request']),
      keyId = _str(j['key_id']),
      fingerprint = _str(j['fingerprint']),
      expiresAt = _time(j['expires_at']),
      ssh = j['ssh'] == true;

  final String clusterId;
  final String clusterName;
  final String name;
  final String platform;
  final String request;
  final String keyId;
  final String fingerprint;
  final DateTime? expiresAt;

  /// The request asks for the server login (a co-owner).
  final bool ssh;
}

/// `cluster.state` `recovery`: what is left of a root recovery.
class RecoveryState {
  RecoveryState.fromJson(Map<String, dynamic> j)
    : oldClusterId = _str(j['old_cluster_id']),
      unrecovered = [for (final n in (j['unrecovered'] as List?) ?? const []) '$n'];

  final String oldClusterId;

  /// Servers of the old cluster this app does not log in to: not moved
  /// yet, or lost (until removed).
  final List<String> unrecovered;
}

/// The role of an admin key (docs/CORE-API.md, `admin.list`).
enum AdminRole { main, coOwner, helper }

/// An entry of `cluster.list`: a network this device manages (or is on
/// its way to managing).
class ManagedNetwork {
  ManagedNetwork.fromJson(Map<String, dynamic> j)
    : id = _str(j['id']),
      active = j['active'] == true,
      state = _str(j['state']),
      clusterId = _str(j['cluster_id']),
      name = _str(j['name']),
      role = switch (j['role']) {
        'main' => AdminRole.main,
        'co_owner' => AdminRole.coOwner,
        'helper' => AdminRole.helper,
        _ => null,
      },
      servers = _int(j['servers']),
      clients = _int(j['clients']),
      devices = _int(j['devices']),
      ssh = j['ssh'] == true,
      setupUnfinished = j['setup_unfinished'] == true,
      takeover = j['takeover'] == true,
      recovery = j['recovery'] is Map ? RecoveryState.fromJson((j['recovery'] as Map).cast<String, dynamic>()) : null,
      join = j['join'] is Map ? JoinState.fromJson((j['join'] as Map).cast<String, dynamic>()) : null,
      errorCode = _str((j['error'] as Map?)?['code']);

  /// The ID in the list (`n-…`): stays while the network is listed.
  final String id;
  final bool active;

  /// `ready`, `joining`, `recovering`, `takeover`, `damaged`.
  final String state;
  final String clusterId;
  final String name;

  /// This device's role in a `ready` network.
  final AdminRole? role;
  final int servers;
  final int clients;
  final int devices;
  final bool ssh;

  /// Made here and still without a server, person or device (issue #16:
  /// no admin tabs for it, "Continue setting up").
  final bool setupUnfinished;

  /// "Become the main device" did not finish.
  final bool takeover;
  final RecoveryState? recovery;
  final JoinState? join;
  final String errorCode;

  bool get ready => state == 'ready';

  /// Usable for admin work: ready and set up.
  bool get usable => ready && !setupUnfinished;

  static List<ManagedNetwork> listFrom(Map<String, dynamic> j) =>
      _list(j['networks']).map(ManagedNetwork.fromJson).toList();
}

/// An entry of `admin.list`.
class AdminKeyInfo {
  AdminKeyInfo.fromJson(Map<String, dynamic> j)
    : id = _str(j['id']),
      root = j['root'] == true,
      revoked = j['revoked'] == true,
      self = j['self'] == true,
      name = _str(j['name']),
      platform = _str(j['platform']),
      grantedAt = _time(j['granted_at']),
      fingerprint = _str(j['fingerprint']),
      ssh = j['ssh'] == true;

  final String id;

  /// The cluster's root key ("main device"): it grants and revokes the
  /// others.
  final bool root;
  final bool revoked;

  /// This app's key.
  final bool self;

  /// From the root's `admin_info` record; empty if there is none.
  final String name;

  /// `android`, `macos`, `cli` or empty.
  final String platform;
  final DateTime? grantedAt;

  /// The key ID in groups (`a1b2 c3d4 e5f6 0718`), as people compare it.
  final String fingerprint;

  /// The key may log in to servers (the root; a co-owner).
  final bool ssh;

  AdminRole get role => root
      ? AdminRole.main
      : ssh
      ? AdminRole.coOwner
      : AdminRole.helper;

  /// [fingerprint], or the ID grouped the same way (an older core).
  String get printable => fingerprint.isNotEmpty ? fingerprint : groupHex(id);

  static List<AdminKeyInfo> listFromJson(Map<String, dynamic> j) => [
    for (final m in _list(j['admins'])) AdminKeyInfo.fromJson(m),
  ];
}

/// A hex ID in groups of four (`088f ac5a 9ab9 87f7`), as the core shows
/// fingerprints: easier to compare by eye or read aloud.
String groupHex(String hex) {
  final b = StringBuffer();
  for (var i = 0; i < hex.length; i += 4) {
    if (i > 0) b.write(' ');
    b.write(hex.substring(i, i + 4 > hex.length ? hex.length : i + 4));
  }
  return b.toString();
}

/// An admin invitation of the main device (`admin.pair`, `admin.pairings`).
class Pairing {
  Pairing.fromJson(Map<String, dynamic> j)
    : pairingId = _str(j['pairing_id']),
      link = _str(j['link']),
      expiresAt = _time(j['expires_at']),
      ssh = j['ssh'] == true,
      name = _str(j['name']),
      nodes = [for (final n in (j['nodes'] as List?) ?? const []) '$n'];

  final String pairingId;

  /// `kvn://a/...` (only in the answer of admin.pair): the QR payload; it
  /// holds the pairing secret, so it is never logged.
  final String link;
  final DateTime? expiresAt;

  /// Offers the server login (a co-owner).
  final bool ssh;
  final String name;
  final List<String> nodes;

  static List<Pairing> listFrom(Map<String, dynamic> r) => _list(r['pairings']).map(Pairing.fromJson).toList();
}

/// `admin.inspect_request`: what a `kvn://r/` answer says, for the
/// confirmation on the main device.
class AdminRequestInfo {
  AdminRequestInfo.fromJson(Map<String, dynamic> j)
    : name = _str(j['name']),
      platform = _str(j['platform']),
      keyId = _str(j['key_id']),
      fingerprint = _str(j['fingerprint']),
      ssh = j['ssh'] == true,
      pairingId = _str(j['pairing_id']),
      valid = j['valid'] != false,
      error = _str(j['error']),
      message = _str(j['message']);

  final String name;
  final String platform;
  final String keyId;
  final String fingerprint;

  /// The device gets the server login (a co-owner).
  final bool ssh;
  final String pairingId;

  /// False: admin.grant would refuse with [error].
  final bool valid;
  final String error;
  final String message;
}

/// `admin.inspect_link`: what a `kvn://a/` invitation says, before
/// joining.
class AdminLinkInfo {
  AdminLinkInfo.fromJson(Map<String, dynamic> j)
    : clusterId = _str(j['cluster_id']),
      clusterName = _str(j['cluster_name']),
      name = _str(j['name']),
      expiresAt = _time(j['expires_at']),
      expired = j['expired'] == true,
      ssh = j['ssh'] == true,
      nodes = _list(j['nodes']).map((n) => _str(n['address'])).toList();

  final String clusterId;
  final String clusterName;

  /// The suggested name of this device.
  final String name;
  final DateTime? expiresAt;
  final bool expired;

  /// The invitation offers the server login (a co-owner).
  final bool ssh;
  final List<String> nodes;
}

/// `admin.revoke_plan`: what revoking a key does.
class RevokePlan {
  RevokePlan.fromJson(Map<String, dynamic> j)
    : key = _str(j['key']),
      name = _str(j['name']),
      fingerprint = _str(j['fingerprint']),
      discard = j['discard'] == true,
      ssh = j['ssh'] == true,
      items = _list(j['items']).map(RevokeItem.fromJson).toList();

  final String key;
  final String name;
  final String fingerprint;
  final bool discard;
  final bool ssh;
  final List<RevokeItem> items;
}

/// A record of the revoked key in [RevokePlan].
class RevokeItem {
  RevokeItem.fromJson(Map<String, dynamic> j)
    : ref = _str(j['ref']),
      group = _str(j['group']),
      kind = _str(j['kind']),
      id = _str(j['id']),
      name = _str(j['name']),
      client = _str(j['client']),
      deleted = j['deleted'] == true,
      keep = j['keep'] == true,
      choice = j['choice'] == true,
      needs = [for (final n in (j['needs'] as List?) ?? const []) '$n'];

  /// `kind/id`, as `admin.revoke` `keep` takes it.
  final String ref;

  /// `servers`, `people`, `devices`, `service`, `admins`, `other`.
  final String group;
  final String kind;
  final String id;
  final String name;

  /// A device's person.
  final String client;

  /// The key's version is a deletion.
  final bool deleted;

  /// Kept (signed again by the root) by default.
  final bool keep;

  /// The owner may change [keep].
  final bool choice;

  /// Refs of other items kept together with this one.
  final List<String> needs;
}

/// One server of the SSH login change in `admin.grant` / `admin.revoke`.
class SshServerResult {
  SshServerResult.fromJson(Map<String, dynamic> j)
    : server = _str(j['server']),
      ok = j['ok'] == true,
      error = _str(j['error']);

  final String server;
  final bool ok;
  final String error;

  static List<SshServerResult> listFrom(Object? v) => _list(v).map(SshServerResult.fromJson).toList();
}

/// Event `record.overwritten`: another admin replaced a change this app
/// made in the last minutes.
class OverwriteNote {
  OverwriteNote.fromJson(Map<String, dynamic> j, this.time)
    : kind = _str(j['kind']),
      id = _str(j['id']),
      name = _str(j['name']),
      deleted = j['deleted'] == true,
      by = _str(j['by']),
      byName = _str(j['by_name']),
      network = _str(j['network']);

  /// `client`, `policy`, `device`, `node`, `cluster`.
  final String kind;
  final String id;
  final String name;
  final bool deleted;
  final String by;
  final String byName;
  final DateTime time;

  /// The managed network of the call that noticed it (empty with a core
  /// before issue #17): shown only on that network's screens.
  final String network;
}

/// An entry of `server.list`.
class ServerInfo {
  ServerInfo.fromJson(Map<String, dynamic> j)
    : name = _str(j['name']),
      host = _str(j['host']),
      sshPort = _int(j['ssh_port']),
      nodeId = _str(j['node_id']),
      status = _str(j['status']),
      address = _str(j['address']),
      vlessPort = _int(j['vless_port']),
      sni = _str(j['sni']),
      hostKey = _str(j['host_key']),
      managed = j['managed'] != false;

  final String name;
  final String host;
  final int sshPort;
  final String nodeId;

  /// `active`, `retiring`, `excluded` or `missing record`.
  final String status;
  final String address;
  final int vlessPort;
  final String sni;
  final String hostKey;

  /// This device can log in to the server over SSH (it is in the app's
  /// list). A node of the cluster's records that it cannot (not recovered
  /// here) has false: it is managed inside VLESS like the others (status,
  /// role, removal), but its agent cannot be upgraded from here.
  final bool managed;

  static List<ServerInfo> listFrom(Map<String, dynamic> r) => _list(r['servers']).map(ServerInfo.fromJson).toList();
}

/// An entry of `server.status`.
class ServerHealth {
  ServerHealth.fromJson(Map<String, dynamic> j)
    : name = _str(j['name']),
      problem = _str(j['problem']),
      error = _str(j['error']),
      agentVersion = _str((j['health'] as Map?)?['agent_version']),
      xrayVersion = _str((j['health'] as Map?)?['xray_version']),
      xrayRunning = (j['health'] as Map?)?['xray_running'] == true,
      xrayUsers = _int((j['health'] as Map?)?['xray_users']),
      cpuPercent = ((j['health'] as Map?)?['cpu_percent'] as num?)?.toDouble() ?? 0,
      memUsed = _int((j['health'] as Map?)?['mem_used']),
      memTotal = _int((j['health'] as Map?)?['mem_total']),
      diskUsed = _int((j['health'] as Map?)?['disk_used']),
      diskTotal = _int((j['health'] as Map?)?['disk_total']),
      uptimeSec = _int((j['health'] as Map?)?['uptime_sec']),
      viaName = _str(((j['health'] as Map?)?['via'] as Map?)?['name']),
      viaAgeSec = _int(((j['health'] as Map?)?['via'] as Map?)?['age_sec']),
      hasVia = (j['health'] as Map?)?['via'] is Map,
      viaReportTime = _time(((j['health'] as Map?)?['via'] as Map?)?['report_time']),
      time = _time((j['health'] as Map?)?['time']),
      outdated = j['outdated'] == true,
      path = _str(j['path']),
      peers = _list((j['health'] as Map?)?['peers']).map(PeerSync.fromJson).toList(),
      hasFeatures = (j['health'] as Map?)?['features'] is List,
      features = ((j['health'] as Map?)?['features'] as List?)?.whereType<String>().toList() ?? const [],
      hasHealth = j['health'] is Map;

  /// What the agent supports beyond M2.2 ([hasFeatures]: the health says;
  /// fakes and very old agents do not).
  final bool hasFeatures;
  final List<String> features;

  /// The agent does not hand the network's rules to devices (an agent
  /// before M5.4; docs/M5.md 4.2).
  bool get lacksNetworkRules => hasFeatures && !features.contains('routing');

  final String name;

  /// Empty, `unreachable`, `agent_error` or `not_managed`.
  final String problem;

  /// The agent is older than this app (docs/M3.md, 7.5).
  final bool outdated;

  /// How the server was read: `vless` (the admin channel inside VLESS,
  /// docs/M3.md 7.7), `ssh`, or empty (not read).
  final String path;

  /// The server's exchange with each neighbour (as of the report, with
  /// [hasVia]); [time] is the server's clock when it said so.
  final List<PeerSync> peers;
  final DateTime? time;
  final String error;
  final bool hasHealth;
  final String agentVersion;
  final String xrayVersion;
  final bool xrayRunning;
  final int xrayUsers;
  final double cpuPercent;
  final int memUsed;
  final int memTotal;
  final int diskUsed;
  final int diskTotal;
  final int uptimeSec;

  /// The server was not reached: the health is from its latest report held
  /// by the neighbour [viaName], made [viaAgeSec] seconds ago.
  final bool hasVia;
  final String viaName;
  final int viaAgeSec;
  final DateTime? viaReportTime;

  /// The server's clock at the moment its [peers] are reported: the
  /// report's time, or its health's.
  DateTime get peersAt => (hasVia ? viaReportTime : time) ?? DateTime.now();

  static List<ServerHealth> listFrom(Map<String, dynamic> r) => _list(r['servers']).map(ServerHealth.fromJson).toList();
}

/// A server's exchange with one neighbour (`health.peers`).
class PeerSync {
  PeerSync.fromJson(Map<String, dynamic> j)
    : nodeId = _str(j['node_id']),
      name = _str(j['name']),
      lastSync = _time(j['last_sync']),
      inSync = j['in_sync'] == true,
      error = _str(j['error']);

  final String nodeId;
  final String name;

  /// End of the last successful round (the server's clock); null: none
  /// since the agent started.
  final DateTime? lastSync;
  final bool inSync;

  /// Why the last round failed; empty if it did not.
  final String error;
}

/// The outcome of `server.remove`.
class ServerRemoved {
  ServerRemoved.fromJson(Map<String, dynamic> j)
    : name = _str(j['name']),
      compromised = j['compromised'] == true,
      uninstalled = j['uninstalled'] == true,
      warnings = [for (final w in (j['warnings'] as List?) ?? const []) '$w'],
      devices = _int(j['devices']);

  final String name;
  final bool compromised;
  final bool uninstalled;

  /// What could not be done (the core's English text).
  final List<String> warnings;

  /// Devices whose credentials the removed server knew.
  final int devices;
}

/// An entry of `client.list`.
class ClientInfo {
  ClientInfo.fromJson(Map<String, dynamic> j)
    : id = _str(j['id']),
      name = _str(j['name']),
      status = _str(j['status']),
      devices = _int(j['devices']),
      maxDevices = _int(j['max_devices']),
      quotaBytes = _int(j['quota_bytes']),
      expiresAt = _time(j['expires_at']),
      policyMissing = j['policy_missing'] == true,
      usedBytes = _int(j['used_bytes']),
      period = _str(j['period']);

  final String id;
  final String name;

  /// `active`, `paused` or `revoked`.
  final String status;
  final int devices;
  final int maxDevices;
  final int quotaBytes;
  final DateTime? expiresAt;
  final bool policyMissing;
  final int usedBytes;
  final String period;

  static List<ClientInfo> listFrom(Map<String, dynamic> r) => _list(r['clients']).map(ClientInfo.fromJson).toList();
}

/// An entry of `device.list`.
class DeviceInfo {
  DeviceInfo.fromJson(Map<String, dynamic> j)
    : id = _str(j['id']),
      name = _str(j['name']),
      clientId = _str(j['client_id']),
      clientName = _str(j['client_name']),
      type = _str(j['type']),
      createdAt = _time(j['created_at']),
      enrolledAt = _time(j['enrolled_at']),
      enrollConflict = j['enroll_conflict'] == true,
      inviteExpiresAt = _time(j['invite_expires_at']),
      allowed = j['allowed'] == true,
      blockReason = _str(j['block_reason']);

  final String id;
  final String name;
  final String clientId;
  final String clientName;

  /// `app`, `router` or `third-party`.
  final String type;
  final DateTime? createdAt;
  final DateTime? enrolledAt;

  /// Two app installations used the device's invite (a leaked link).
  final bool enrollConflict;
  final DateTime? inviteExpiresAt;
  final bool allowed;
  final String blockReason;

  static List<DeviceInfo> listFrom(Map<String, dynamic> r) => _list(r['devices']).map(DeviceInfo.fromJson).toList();
}

/// An invite (`device.add` with invite, `device.invite`).
class InviteLink {
  InviteLink.fromJson(Map<String, dynamic> j)
    : deviceId = _str(j['device_id']),
      link = _str(j['link']),
      expiresAt = _time(j['expires_at']);

  final String deviceId;

  /// `kvn://i/...`; also the QR payload.
  final String link;
  final DateTime? expiresAt;
}

/// A static `vless://` link of a device for one server.
class StaticLink {
  StaticLink.fromJson(Map<String, dynamic> j) : server = _str(j['server']), url = _str(j['url']);

  final String server;

  /// Contains the device's credentials.
  final String url;

  static List<StaticLink> listFrom(Object? v) => _list(v).map(StaticLink.fromJson).toList();
}

/// `device.add`.
class AddedDevice {
  AddedDevice.fromJson(Map<String, dynamic> j)
    : deviceId = _str(j['device_id']),
      name = _str(j['name']),
      client = _str(j['client']),
      type = _str(j['type']),
      links = StaticLink.listFrom(j['links']),
      invite = j['invite'] is Map ? InviteLink.fromJson((j['invite'] as Map).cast<String, dynamic>()) : null;

  final String deviceId;
  final String name;
  final String client;
  final String type;
  final List<StaticLink> links;
  final InviteLink? invite;
}

/// `profile.inspect`: what an invite link says, before accepting.
class InviteInfo {
  InviteInfo.fromJson(Map<String, dynamic> j)
    : clusterId = _str(j['cluster_id']),
      deviceId = _str(j['device_id']),
      expiresAt = _time(j['expires_at']),
      expired = j['expired'] == true,
      nodes = _list(j['nodes']).map((n) => _str(n['address'])).toList(),
      accessId = _str(j['access_id']);

  final String clusterId;
  final String deviceId;
  final DateTime? expiresAt;
  final bool expired;
  final List<String> nodes;

  /// The stored connection accepting it would renew (same network and
  /// device, or an ended connection of that network); empty: it is added.
  final String accessId;
}

/// A connection of this device (an entry of `profile.list`): one network
/// it can connect through, with its own device key and state. [state] is
/// null when its data cannot be read ([errorCode] says why).
class AccessEntry {
  AccessEntry.fromJson(Map<String, dynamic> j)
    : id = _str(j['id']),
      active = j['active'] == true,
      state = j['state'] is Map ? ProfileState.fromJson((j['state'] as Map).cast<String, dynamic>()) : null,
      errorCode = _str((j['error'] as Map?)?['code']);

  const AccessEntry({required this.id, this.active = false, this.state, this.errorCode = ''});

  final String id;
  final bool active;
  final ProfileState? state;
  final String errorCode;

  AccessEntry copyWith({bool? active, ProfileState? state}) => AccessEntry(
    id: id,
    active: active ?? this.active,
    state: state ?? this.state,
    errorCode: state != null ? '' : errorCode,
  );

  static List<AccessEntry> listFrom(Map<String, dynamic> j) => _list(j['accesses']).map(AccessEntry.fromJson).toList();
}

/// The client profile state (`profile.state`, `profile.accept`,
/// `profile.refresh`, event `profile.changed`); no credentials.
class ProfileState {
  ProfileState.fromJson(Map<String, dynamic> j)
    : clusterId = _str(j['cluster_id']),
      clusterName = _str(j['cluster_name']),
      deviceId = _str(j['device_id']),
      deviceName = _str(j['device_name']),
      clientName = _str(j['client_name']),
      state = _str((j['status'] as Map?)?['state']),
      reason = _str((j['status'] as Map?)?['reason']),
      period = _str((j['usage'] as Map?)?['period']),
      deviceUp = _int((j['usage'] as Map?)?['device_up']),
      deviceDown = _int((j['usage'] as Map?)?['device_down']),
      clientUsed = _int((j['usage'] as Map?)?['client_used']),
      quotaBytes = _int(j['quota_bytes']),
      expiresAt = _time(j['expires_at']),
      servers = _list(j['nodes']).map((n) => _str(n['name'])).where((s) => s.isNotEmpty).toList(),
      updatedAt = _time(j['updated_at']),
      lastError = _str(j['last_error']);

  /// The network this device connects through (its root key ID; the same
  /// value as [ClusterState.id] of the network's admin apps).
  final String clusterId;
  final String clusterName;

  /// This device's ID in that network (`d-…`).
  final String deviceId;
  final String deviceName;
  final String clientName;

  /// `active`, `paused`, `revoked`, `expired`, `over_quota`, `blocked`.
  final String state;

  /// `client_paused`, `client_revoked`, `device_revoked`, `device_reset`
  /// (access moved to another installation), `expired`, `quota_exceeded`,
  /// `device_limit`, `policy_missing`, `client_missing`, `unknown` (empty
  /// when active).
  final String reason;
  final String period;
  final int deviceUp;
  final int deviceDown;
  final int clientUsed;
  final int quotaBytes;
  final DateTime? expiresAt;
  final List<String> servers;
  final DateTime? updatedAt;
  final String lastError;
}

/// Traffic counters of the engine (`vpn.stats`, `vpn.state` stats):
/// [uplink] and [downlink] through the tunnel, the `direct_*` ones past it
/// (the local network, split tunnelling).
class VpnStats {
  const VpnStats({this.uplink = 0, this.downlink = 0, this.directUplink = 0, this.directDownlink = 0});

  VpnStats.fromJson(Map<String, dynamic> j)
    : uplink = _int(j['uplink']),
      downlink = _int(j['downlink']),
      directUplink = _int(j['direct_uplink']),
      directDownlink = _int(j['direct_downlink']);

  final int uplink;
  final int downlink;
  final int directUplink;
  final int directDownlink;

  int get direct => directUplink + directDownlink;
}

/// A "my sites" entry of split tunnelling (`routing.get` device.rules):
/// the entry as typed and its action, `proxy` (through the VPN) or
/// `direct`.
class RoutingRule {
  const RoutingRule({required this.entry, required this.action});

  RoutingRule.fromJson(Map<String, dynamic> j) : entry = _str(j['entry']), action = _str(j['action']);

  final String entry;
  final String action;

  Map<String, Object?> toJson() => {'entry': entry, 'action': action};
}

/// A size limit a list exceeded (as in errors: `limit`).
typedef RoutingLimit = ErrorLimit;

/// Why the last update of a downloaded list failed (its last good copy,
/// if any, still applies): `server_unreachable`, `url_refused`,
/// `fetch_failed`, `limit_exceeded` (with [limit]), `list_invalid`,
/// `cancelled`.
class ListFailure {
  const ListFailure({required this.code, this.message = '', this.limit, this.at});

  static ListFailure? fromJson(Object? j) {
    if (j is! Map) return null;
    final m = j.cast<String, dynamic>();
    return ListFailure(
      code: _str(m['code']),
      message: _str(m['message']),
      limit: ErrorLimit.fromJson(m['limit']),
      at: _time(m['at']),
    );
  }

  final String code;
  final String message;
  final RoutingLimit? limit;
  final DateTime? at;
}

/// A list enabled (or kept off) on the device (`routing.get`
/// device.lists): an imported file, a preset or a list by URL.
class RoutingList {
  RoutingList.fromJson(Map<String, dynamic> j)
    : id = _str(j['id']),
      name = _str(j['name']),
      action = _str(j['action']),
      enabled = j['enabled'] == true,
      source = switch (_str(j['source'])) {
        'preset' => 'preset',
        'url' => 'url',
        'inline' => 'inline',
        _ => 'file',
      },
      fromNetwork = false,
      entries = const [],
      _host = '',
      file = _str(j['file']),
      preset = _str(j['preset']),
      url = _str(j['url']),
      format = _str(j['format']),
      domains = _int(j['domains']),
      cidrs = _int(j['cidrs']),
      active = j['active'] == true,
      error = _errorCode(_str(j['error'])),
      errorMessage = _str(j['error_message']),
      limit = ErrorLimit.fromJson(j['limit']),
      updatedAt = _time(j['updated_at']),
      snapshot = j['snapshot'] == true,
      stale = j['stale'] == true,
      loading = j['loading'] == true,
      updateError = ListFailure.fromJson(j['update_error']);

  /// A list of the network's rules (`routing.get` network.lists): always
  /// on, read-only here; a list by URL shows only its host; an inline
  /// list its entries.
  RoutingList.network(Map<String, dynamic> j)
    : id = _str(j['id']),
      name = _str(j['name']),
      action = _str(j['action']),
      enabled = true,
      source = switch (_str(j['source'])) {
        'preset' => 'preset',
        'url' => 'url',
        _ => 'inline',
      },
      file = '',
      preset = _str(j['preset']),
      url = '',
      _host = _str(j['host']),
      format = _str(j['format']),
      entries = (j['entries'] as List?)?.whereType<String>().toList() ?? const [],
      fromNetwork = true,
      domains = _int(j['domains']),
      cidrs = _int(j['cidrs']),
      active = j['active'] == true,
      error = _errorCode(_str(j['error'])),
      errorMessage = _str(j['error_message']),
      limit = ErrorLimit.fromJson(j['limit']),
      updatedAt = _time(j['updated_at']),
      snapshot = j['snapshot'] == true,
      stale = j['stale'] == true,
      loading = j['loading'] == true,
      updateError = ListFailure.fromJson(j['update_error']);

  /// An older core sent English text ("limit_exceeded: ..."): its code.
  static String _errorCode(String e) {
    if (e.isEmpty || RegExp(r'^[a-z_]+$').hasMatch(e)) return e;
    return e.startsWith('limit_exceeded') ? 'limit_exceeded' : 'file_missing';
  }

  final String id;
  final String name;
  final String action;
  final bool enabled;

  /// `file`, `preset` or `url`; `inline` for a network's list with its
  /// entries in the record.
  final String source;

  /// The list comes from the network's rules ([RoutingList.network]).
  final bool fromNetwork;

  /// The entries of a network's inline list, as the screen shows them.
  final List<String> entries;
  final String _host;

  /// The stored file's ID (the SHA-256 of its text).
  final String file;

  /// The preset's ID (`ru-direct`, `ru-blocked`, `ru-blocked-full`).
  final String preset;

  /// The list's URL and format (lists by URL).
  final String url;
  final String format;
  final int domains;
  final int cidrs;

  /// Its rules apply now (on, the mode applies lists, within the limits).
  final bool active;

  /// Why an enabled list does not apply: `limit_exceeded` (with [limit]),
  /// `not_loaded`, `file_missing`, `unknown_preset`.
  final String error;

  /// The same in English, from the core.
  final String errorMessage;
  final RoutingLimit? limit;

  /// Presets and lists by URL: the content in use was current then (the
  /// last download or the snapshot's date); it is the app's snapshot; not
  /// updated for 14 days; downloading now; the last update failed.
  final DateTime? updatedAt;
  final bool snapshot;
  final bool stale;
  final bool loading;
  final ListFailure? updateError;

  bool get isFile => source == 'file';
  bool get isPreset => source == 'preset';
  bool get isUrl => source == 'url';
  bool get isInline => source == 'inline';

  /// The host of a list by URL.
  String get host => _host.isNotEmpty ? _host : (Uri.tryParse(url)?.host ?? url);

  /// The list as `routing.set` keeps it (its source), with changes.
  Map<String, Object?> toSet({bool? enabled, String? action}) => {
    'id': id,
    if (!isPreset) 'name': name,
    'action': action ?? this.action,
    'enabled': enabled ?? this.enabled,
    if (isFile) 'file': file,
    if (isPreset) 'preset': preset,
    if (isUrl) 'url': url,
    if (isUrl && format.isNotEmpty) 'format': format,
  };
}

/// A preset of the app's catalogue (`routing.get` presets,
/// `routing.presets`).
class RoutingPreset {
  RoutingPreset.fromJson(Map<String, dynamic> j)
    : id = _str(j['id']),
      action = _str(j['action']),
      heavy = j['heavy'] == true,
      snapshotAt = _time(j['snapshot_at']),
      domains = _int(j['domains']),
      cidrs = _int(j['cidrs']),
      everyHours = _int(j['every_hours']),
      hosts = (j['hosts'] as List?)?.whereType<String>().toList() ?? const [];

  final String id;
  final String action;

  /// Large (tens of MB of the engine's memory), downloaded when enabled.
  final bool heavy;

  /// The snapshot built into the app (none for a heavy preset) and its
  /// size.
  final DateTime? snapshotAt;
  final int domains;
  final int cidrs;
  final int everyHours;
  final List<String> hosts;
}

/// How the update of one list went (`routing.update`, `routing.updated`).
class ListUpdate {
  ListUpdate.fromJson(Map<String, dynamic> j)
    : id = _str(j['id']),
      updated = j['updated'] == true,
      error = ListFailure.fromJson(j['error']);

  static List<ListUpdate> listFrom(Object? v) => _list(v).map(ListUpdate.fromJson).toList();

  final String id;

  /// The content changed.
  final bool updated;
  final ListFailure? error;
}

/// Split tunnelling settings of a connection and what they compile to
/// (`routing.get`, `routing.set`).
class RoutingInfo {
  RoutingInfo.fromJson(Map<String, dynamic> j)
    : id = _str(j['id']),
      mode = _str(j['mode']),
      modeEffective = _str(j['mode_effective']),
      rules = _list((j['device'] as Map?)?['rules']).map(RoutingRule.fromJson).toList(),
      lists = _list((j['device'] as Map?)?['lists']).map(RoutingList.fromJson).toList(),
      presets = _list(j['presets']).map(RoutingPreset.fromJson).toList(),
      direct = j['direct'] == true,
      actionsKnown = j['actions'] is Map,
      actionProxy = (j['actions'] as Map?)?['proxy'] == true,
      actionDirect = (j['actions'] as Map?)?['direct'] == true,
      maxRules = _int((j['limits'] as Map?)?['rules']),
      maxLists = _int((j['limits'] as Map?)?['lists']),
      maxFileBytes = _int((j['limits'] as Map?)?['file_bytes']),
      network = j['network'] is Map ? RoutingNetwork.fromJson((j['network'] as Map).cast<String, dynamic>()) : null,
      networkUnreadable = j['network_unreadable'] == true,
      summary = (j['summary'] as Map?)?.cast<String, dynamic>() ?? const {};

  /// The network's rules (docs/M5.md 4; null: the network sets none, or
  /// an older core).
  final RoutingNetwork? network;

  /// The network has rules this app version cannot read (they do not
  /// apply here).
  final bool networkUnreadable;

  /// The connection (`a-…`).
  final String id;

  /// The device owner's choice: `network`, `all`, `except`, `only`.
  final String mode;

  /// What applies: `all`, `except` or `only` (`network` without network
  /// rules is `all`).
  final String modeEffective;
  final List<RoutingRule> rules;

  /// Every list in the order they apply (files and lists by URL, then
  /// presets).
  final List<RoutingList> lists;

  /// The app's catalogue of presets (empty with an older core).
  final List<RoutingPreset> presets;

  /// Some traffic besides the local network goes direct: the status and
  /// the notification say so.
  final bool direct;

  /// Whether a rule in force sends something through the VPN / direct
  /// ([actionsKnown]: the core says so; an older core does not).
  final bool actionsKnown;
  final bool actionProxy;
  final bool actionDirect;
  final int maxRules;
  final int maxLists;
  final int maxFileBytes;

  /// Modes and counts only, for diagnostics.
  final Map<String, dynamic> summary;

  /// The effective mode for the UI: one of `all`, `except`, `only`.
  String get shownMode => switch (modeEffective) {
    'except' || 'only' => modeEffective,
    _ => 'all',
  };

  /// The mode the screen shows as chosen: `network` ("as the network
  /// sets") when the device follows the network and the network has rules;
  /// else [shownMode] (without network rules "as the network sets" is
  /// "everything", as in M5.1).
  String get selectedMode => network != null && mode == 'network' ? 'network' : shownMode;

  /// The device's list of preset [id], if it has one.
  RoutingList? presetList(String id) => lists.where((l) => l.isPreset && l.preset == id).firstOrNull;

  List<Map<String, Object?>> listsToSet() => [for (final l in lists) l.toSet()];
}

/// The network's rules as a device sees them (`routing.get` network).
class RoutingNetwork {
  RoutingNetwork.fromJson(Map<String, dynamic> j)
    : mode = switch (_str(j['mode'])) {
        'all' || 'except' || 'only' => _str(j['mode']),
        _ => '',
      },
      updatedAt = _time(j['updated_at']),
      lists = _list(j['lists']).map(RoutingList.network).toList();

  /// The network's default mode for devices "as the network sets"
  /// (`all`, `except`, `only`; '' when the network sets none).
  final String mode;
  final DateTime? updatedAt;

  /// The network's lists in the order they apply.
  final List<RoutingList> lists;
}

/// A list of the network's rules as the admin edits them
/// (`cluster.routing_get`).
class NetworkRuleList {
  const NetworkRuleList({
    this.id = '',
    this.name = '',
    required this.action,
    required this.source,
    this.preset = '',
    this.url = '',
    this.format = '',
    this.entries = const [],
    this.domains = 0,
    this.cidrs = 0,
  });

  NetworkRuleList.fromJson(Map<String, dynamic> j)
    : id = _str(j['id']),
      name = _str(j['name']),
      action = _str(j['action']),
      source = switch (_str(j['source'])) {
        'preset' => 'preset',
        'url' => 'url',
        _ => 'inline',
      },
      preset = _str(j['preset']),
      url = _str(j['url']),
      format = _str(j['format']),
      entries = (j['entries'] as List?)?.whereType<String>().toList() ?? const [],
      domains = _int(j['domains']),
      cidrs = _int(j['cidrs']);

  final String id;
  final String name;

  /// `proxy`, `direct` (`block` only from a record made elsewhere).
  final String action;

  /// `preset`, `url` or `inline`.
  final String source;
  final String preset;
  final String url;
  final String format;

  /// An inline list's entries as the admin typed them (display form).
  final List<String> entries;
  final int domains;
  final int cidrs;

  bool get isPreset => source == 'preset';
  bool get isUrl => source == 'url';
  bool get isInline => source == 'inline';

  String get host => Uri.tryParse(url)?.host ?? url;

  /// The list as `cluster.routing_set` takes it.
  Map<String, Object?> toSet() => {
    if (id.isNotEmpty) 'id': id,
    if (name.isNotEmpty) 'name': name,
    'action': action,
    if (isPreset) 'preset': preset,
    if (isUrl) 'url': url,
    if (isUrl && format.isNotEmpty) 'format': format,
    if (isInline) 'entries': entries,
  };
}

/// A server and whether it hands the network's rules to devices.
class NetworkRuleServer {
  NetworkRuleServer.fromJson(Map<String, dynamic> j)
    : name = _str(j['name']),
      nodeId = _str(j['node_id']),
      routing = j['routing'] is bool ? j['routing'] as bool : null;

  final String name;
  final String nodeId;

  /// true: it delivers the rules; false: its agent is too old; null:
  /// unknown (not reached, no report).
  final bool? routing;
}

/// The network's rules for its admin (`cluster.routing_get`,
/// `cluster.routing_set`).
class NetworkRules {
  NetworkRules.fromJson(Map<String, dynamic> j)
    : exists = j['routing'] is Map,
      mode = switch (_str((j['routing'] as Map?)?['mode'])) {
        'all' || 'except' || 'only' => _str((j['routing'] as Map?)?['mode']),
        _ => '',
      },
      lists = _list((j['routing'] as Map?)?['lists']).map(NetworkRuleList.fromJson).toList(),
      updatedAt = _time((j['routing'] as Map?)?['updated_at']),
      unreadable = j['unreadable'] == true,
      servers = _list(j['servers']).map(NetworkRuleServer.fromJson).toList(),
      presets = _list(j['presets']).map(RoutingPreset.fromJson).toList(),
      maxLists = _int((j['limits'] as Map?)?['lists']),
      maxEntries = _int((j['limits'] as Map?)?['entries']),
      delivered = (j['delivery'] as Map?) == null ? null : _int((j['delivery'] as Map)['delivered']),
      deliveryServers = _int((j['delivery'] as Map?)?['servers']);

  /// The network has rules (a live record).
  final bool exists;

  /// The default mode for devices "as the network sets" ('' none).
  final String mode;
  final List<NetworkRuleList> lists;
  final DateTime? updatedAt;

  /// The network has a rules record this app cannot read (a newer
  /// version wrote it); saving here replaces it.
  final bool unreadable;
  final List<NetworkRuleServer> servers;
  final List<RoutingPreset> presets;
  final int maxLists;
  final int maxEntries;

  /// After a save: on how many of [deliveryServers] servers it landed
  /// (null: not a save's answer).
  final int? delivered;
  final int deliveryServers;

  /// Servers whose agent does not hand the rules to devices.
  List<String> get lacking => [
    for (final s in servers)
      if (s.routing == false) s.name,
  ];

  /// Servers nobody could tell about.
  List<String> get unknown => [
    for (final s in servers)
      if (s.routing == null) s.name,
  ];
}

/// `routing.apps_get`: which apps go through the VPN (Android, one
/// setting for the device, docs/M5.md 10.1).
class AppsInfo {
  const AppsInfo({this.mode = 'all', this.packages = const [], this.maxPackages = 1000});

  AppsInfo.fromJson(Map<String, dynamic> j)
    : mode = switch (_str(j['mode'])) {
        'exclude' => 'exclude',
        'only' => 'only',
        _ => 'all',
      },
      packages = [
        for (final p in (j['packages'] is List ? j['packages'] as List : const []))
          if (p is String) p,
      ],
      maxPackages = _int((j['limits'] as Map?)?['packages']);

  /// `all` (every app through the VPN), `exclude` (all but [packages]),
  /// `only` (only [packages]).
  final String mode;

  /// The selected packages (kept in `all` too, for when the mode comes
  /// back).
  final List<String> packages;
  final int maxPackages;

  /// Some apps go around the VPN (the status says so). In `only` that is
  /// so unless none of the selected apps is installed (then every app goes
  /// through the VPN; the apps screen says that).
  bool get bypass => mode == 'only' || (mode == 'exclude' && packages.isNotEmpty);
}

/// `routing.parse`: a preview of an import.
class RoutingParse {
  RoutingParse.fromJson(Map<String, dynamic> j)
    : format = _str(j['format']),
      domains = _int(j['domains']),
      cidrs = _int(j['cidrs']),
      skipped = _int(j['skipped']),
      includes = _int(j['includes']),
      samples = (j['samples'] as List?)?.whereType<String>().toList() ?? const [];

  /// `domains`, `cidrs`, `amnezia`, `v2fly`.
  final String format;
  final int domains;
  final int cidrs;

  /// Lines that did not parse.
  final int skipped;

  /// v2fly `include:` lines (skipped).
  final int includes;
  final List<String> samples;
}

/// `routing.check`: where a name or address goes, and why.
class RoutingCheck {
  RoutingCheck.fromJson(Map<String, dynamic> j)
    : query = _str(j['query']),
      kind = _str(j['kind']),
      action = _str(j['action']),
      via = _str(j['via']),
      list = _str(j['list']),
      name = _str(j['name']),
      preset = _str(j['preset']),
      entry = _str(j['entry']),
      byName = j['by_name'] == true;

  /// The name or address checked (normalised).
  final String query;

  /// `domain` or `ip`.
  final String kind;

  /// `proxy`, `direct` (or `block`).
  final String action;

  /// `lan`, `device_rule`, `device_list`, `network_list`, `default`.
  final String via;

  /// The list's ID and name, the matching entry.
  final String list;
  final String name;

  /// The preset's ID when a preset decided.
  final String preset;
  final String entry;

  /// A domain entry decided.
  final bool byName;
}

/// The server the engine runs (`vpn.state` "server", event `vpn.server`).
class VpnServer {
  const VpnServer({
    required this.id,
    this.name = '',
    this.pinned = false,
    this.reason = '',
    this.fromId = '',
    this.fromName = '',
    this.since,
  });

  VpnServer.fromJson(Map<String, dynamic> j)
    : id = _str(j['id']),
      name = _str(j['name']),
      pinned = j['pinned'] == true,
      reason = _str(j['reason']),
      fromId = _str(j['from_id']),
      fromName = _str(j['from_name']),
      since = _time(j['since']);

  /// `vless:<node ID>`.
  final String id;
  final String name;

  /// Pinned by the user (no automatic failover).
  final bool pinned;

  /// How the engine came to run it: `start`, `failover`, `user`,
  /// `profile`; [fromName] is the server before, if another one.
  final String reason;
  final String fromId;
  final String fromName;
  final DateTime? since;

  static VpnServer? maybe(Object? v) {
    if (v is! Map) return null;
    final s = VpnServer.fromJson(v.cast<String, dynamic>());
    return s.id.isEmpty ? null : s;
  }
}

/// A server of the profile with its last check (`vpn.servers`).
class ServerCandidate {
  const ServerCandidate({
    required this.id,
    this.name = '',
    this.state = 'unknown',
    this.latencyMs = 0,
    this.current = false,
  });

  ServerCandidate.fromJson(Map<String, dynamic> j)
    : id = _str(j['id']),
      name = _str(j['name']),
      state = _str(j['state']).isEmpty ? 'unknown' : _str(j['state']),
      latencyMs = _int(j['latency_ms']),
      current = j['current'] == true;

  final String id;
  final String name;

  /// `up` (answered), `down` (did not answer), `unknown` (not checked).
  final String state;
  final int latencyMs;

  /// The engine runs it.
  final bool current;

  ServerCandidate withCurrent(bool c) =>
      ServerCandidate(id: id, name: name, state: state, latencyMs: latencyMs, current: c);
}

/// `vpn.servers`: the profile's servers and the chosen mode.
class ServerList {
  const ServerList({this.servers = const [], this.pinned = ''});

  ServerList.fromJson(Map<String, dynamic> j)
    : servers = _list(j['servers']).map(ServerCandidate.fromJson).toList(),
      pinned = _str(j['pinned']);

  final List<ServerCandidate> servers;

  /// The pinned server's ID; empty: automatic.
  final String pinned;

  bool get automatic => pinned.isEmpty;

  String nameOf(String id) {
    for (final s in servers) {
      if (s.id == id) return s.name;
    }
    return '';
  }

  /// The same list with [current] marked as the one the engine runs.
  ServerList withCurrent(String current) =>
      ServerList(servers: [for (final s in servers) s.withCurrent(s.id == current)], pinned: pinned);

  ServerList withPinned(String id) => ServerList(servers: servers, pinned: id);
}

/// The engine's state (`vpn.start`, `vpn.stop`, `vpn.state`).
class VpnState {
  const VpnState({
    this.state = 'stopped',
    this.mode = '',
    this.lastError = '',
    this.stats = const VpnStats(),
    this.warning = '',
    this.link = '',
    this.server,
  });

  VpnState.fromJson(Map<String, dynamic> j)
    : state = _str(j['state']).isEmpty ? 'stopped' : _str(j['state']),
      mode = _str(j['mode']),
      lastError = _str(j['last_error']).isNotEmpty ? _str(j['last_error']) : _str(j['message']),
      stats = j['stats'] is Map ? VpnStats.fromJson((j['stats'] as Map).cast<String, dynamic>()) : const VpnStats(),
      warning = _str(j['warning']),
      link = _str(j['link']),
      server = VpnServer.maybe(j['server']);

  /// `stopped`, `starting`, `running`, `stopping`, `failed`.
  final String state;
  final String mode;
  final String lastError;
  final VpnStats stats;

  /// Set by the platform (macOS system VPN): `routes_overridden` — the
  /// system sends traffic past the tunnel (another VPN's routes win).
  final String warning;

  /// Whether the server answers through the running tunnel (`vpn.link`):
  /// `checking`, `up`, `down`; empty when nothing watches (VPN off, macOS
  /// extension). `down`: the tunnel is up, the server does not answer.
  final String link;

  /// The server the engine runs, while it runs.
  final VpnServer? server;

  bool get noLink => state == 'running' && link == 'down';

  /// [clearServer] drops [server] (the VPN stopped).
  VpnState copyWith({
    String? state,
    String? lastError,
    VpnStats? stats,
    String? link,
    VpnServer? server,
    bool clearServer = false,
  }) => VpnState(
    state: state ?? this.state,
    mode: mode,
    lastError: lastError ?? this.lastError,
    stats: stats ?? this.stats,
    warning: warning,
    link: link ?? this.link,
    server: clearServer ? null : (server ?? this.server),
  );
}

/// Usage rows (`usage.list`).
class UsageRow {
  UsageRow.fromJson(Map<String, dynamic> j)
    : clientId = _str(j['client_id']),
      deviceId = _str(j['device_id']),
      node = _str(j['node']),
      up = _int(j['up']),
      down = _int(j['down']);

  final String clientId;
  final String deviceId;
  final String node;
  final int up;
  final int down;

  static List<UsageRow> listFrom(Map<String, dynamic> r) => _list(r['rows']).map(UsageRow.fromJson).toList();
}
