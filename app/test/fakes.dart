import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:kvn_app/core/transport.dart';
import 'package:kvn_app/platform.dart';

/// An error a fake method returns ([network]: the managed network the
/// call was about, as the core tags it).
class FakeError implements Exception {
  FakeError(this.code, [this.message = '', this.network = '']);

  final String code;
  final String message;
  final String network;
}

/// A result tagged with the managed network it is about (`network`,
/// `cluster_id` of the envelope, issue #17).
class FakeTagged {
  FakeTagged(this.result, this.network, [this.clusterId = '']);

  final Object? result;
  final String network;
  final String clusterId;
}

typedef FakeMethod = FutureOr<Object?> Function(Map<String, dynamic> request);

/// A [CoreTransport] backed by Dart functions; records calls and lets the
/// test push events.
class FakeTransport implements CoreTransport {
  FakeTransport([Map<String, FakeMethod>? methods]) : methods = {...?methods};

  final Map<String, FakeMethod> methods;
  final List<(String, Map<String, dynamic>)> calls = [];
  final _events = StreamController<String>.broadcast(sync: true);
  String openResponse = '{"result":{"platform":"test","xray_bundled":true}}';
  int _seq = 0;

  /// Requests of [method], in order.
  List<Map<String, dynamic>> requestsOf(String method) => [
    for (final c in calls)
      if (c.$1 == method) c.$2,
  ];

  void emitRaw(String raw) => _events.add(raw);

  void emit(String type, Map<String, Object?> data) {
    _events.add(
      jsonEncode({'seq': ++_seq, 'type': type, 'time': DateTime.now().toUtc().toIso8601String(), 'data': data}),
    );
  }

  @override
  Future<String> open({String? dataDir}) async => openResponse;

  @override
  Future<String> prepareAdminAssets() async => '{"result":{"agents":2,"xray":2}}';

  @override
  Future<String> call(String method, String requestJson) async {
    final req = (jsonDecode(requestJson) as Map).cast<String, dynamic>();
    calls.add((method, req));
    final fn = methods[method];
    if (fn == null) {
      return jsonEncode({
        'error': {'code': 'unknown_method', 'message': 'no fake for $method'},
      });
    }
    try {
      final r = await fn(req);
      if (r is FakeTagged) {
        return jsonEncode({
          'result': r.result ?? {},
          'network': r.network,
          if (r.clusterId.isNotEmpty) 'cluster_id': r.clusterId,
        });
      }
      return jsonEncode({'result': r ?? {}});
    } on FakeError catch (e) {
      return jsonEncode({
        'error': {'code': e.code, 'message': e.message},
        if (e.network.isNotEmpty) 'network': e.network,
      });
    }
  }

  @override
  Stream<String> get events => _events.stream;
}

class FakePlatform implements PlatformServices, VpnServerSelector {
  FakePlatform({this.systemVpn = false, this.settingsDir = ''});

  /// Where the UI settings are kept ('': not kept).
  final String settingsDir;

  String? link;
  final _links = StreamController<void>.broadcast();
  final List<String> shared = [];
  PickedFile? nextFile;

  /// The platform has a usable system VPN (Android, signed macOS builds).
  final bool systemVpn;

  /// What vpnConnect / vpnDisconnect answer (response envelopes).
  FutureOr<String> Function() onVpnConnect = () => '{"result":{"state":"running","mode":"tun"}}';
  FutureOr<String> Function() onVpnDisconnect = () => '{"result":{"state":"stopped"}}';
  int vpnConnects = 0;
  int vpnDisconnects = 0;
  final _notices = StreamController<VpnNotice>.broadcast(sync: true);

  void notice(VpnNotice n) => _notices.add(n);

  @override
  Future<String> vpnConnect() async {
    vpnConnects++;
    return onVpnConnect();
  }

  @override
  Future<String> vpnDisconnect() async {
    vpnDisconnects++;
    return onVpnDisconnect();
  }

  @override
  Stream<VpnNotice> get vpnNotices => _notices.stream;

  /// What vpnState answers (macOS: the engine runs in the extension);
  /// null: the core knows (Android).
  String? vpnStateResponse;
  final _status = StreamController<Map<String, dynamic>>.broadcast(sync: true);

  /// Pushes a system VPN status (macOS).
  void status(Map<String, dynamic> s) => _status.add(s);

  @override
  Future<String?> vpnState() async => vpnStateResponse;

  /// What vpnSelect was told, in order; [onVpnSelect] answers it.
  final List<String> vpnSelects = [];
  FutureOr<String?> Function(String server) onVpnSelect = (_) => null;

  @override
  Future<String?> vpnSelect(String server) async {
    vpnSelects.add(server);
    return onVpnSelect(server);
  }

  @override
  Stream<Map<String, dynamic>> get vpnStatus => _status.stream;

  /// The language the platform keeps (see [PlatformServices.appLanguage]);
  /// [languageSets] records what the app told it.
  String? nativeLanguage;
  final List<String> languageSets = [];

  @override
  Future<String?> appLanguage() async => nativeLanguage;

  @override
  Future<void> setAppLanguage(String code) async {
    languageSets.add(code);
    nativeLanguage = code;
  }

  @override
  Future<AppInfo> appInfo() async => AppInfo(
    name: 'kvn',
    version: '0.1.0',
    build: '1',
    platform: 'test',
    os: 'Test OS',
    device: 'test',
    canScanQr: false,
    settingsDir: settingsDir,
    systemVpn: systemVpn,
  );

  @override
  Future<PickedFile?> pickFile() async => nextFile;

  @override
  Future<String?> scanQr(String prompt) async => null;

  @override
  Future<bool> saveText(String fileName, String text, {String mimeType = 'text/plain'}) async => true;

  @override
  Future<void> shareText(String text, {String? subject, String? title}) async => shared.add(text);

  @override
  Future<String?> takeLink() async {
    final l = link;
    link = null;
    return l;
  }

  void openLink(String l) {
    link = l;
    _links.add(null);
  }

  @override
  Stream<void> get linkAvailable => _links.stream;
}

const testInvite = 'kvn://i/AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8w';

Map<String, Object?> profileJson({
  String state = 'active',
  String reason = '',
  int used = 1500000000,
  int quota = 50000000000,
}) => {
  'cluster_id': 'c1',
  'cluster_name': 'Family',
  'device_id': 'd-1',
  'device_name': 'phone',
  'client_name': 'alice',
  'status': {'state': state, 'reason': reason},
  'usage': {'period': '2026-12', 'device_up': 1000, 'device_down': 2000, 'client_used': used},
  'quota_bytes': quota,
  'expires_at': '2027-01-31T00:00:00Z',
  'nodes': [
    {'id': 'n1', 'name': 'vps1', 'address': '203.0.113.5'},
  ],
  'updated_at': '2026-12-14T10:00:00Z',
  'last_error': '',
};

Map<String, Object?> clusterJson({bool initialized = false, int servers = 0}) => {
  'initialized': initialized,
  'name': initialized ? 'Family' : '',
  'id': initialized ? '088fac5a9ab987f7' : '',
  'admin_key': '',
  'root': initialized,
  'servers': servers,
  'clients': 0,
  'devices': 0,
};

/// An OpenSSH private key with the given cipher in its header (the rest
/// is filler: the form looks only at the header).
String testOpenSshKey(String cipher) {
  final b = BytesBuilder()..add(utf8.encode('openssh-key-v1\x00'));
  void str(String s) {
    final d = utf8.encode(s);
    b
      ..add((ByteData(4)..setUint32(0, d.length)).buffer.asUint8List())
      ..add(d);
  }

  str(cipher);
  str(cipher == 'none' ? 'none' : 'bcrypt');
  str('');
  b.add(List.filled(64, 7));
  final body = base64.encode(b.toBytes());
  final lines = [
    for (var i = 0; i < body.length; i += 70) body.substring(i, i + 70 > body.length ? body.length : i + 70),
  ];
  return '-----BEGIN OPENSSH PRIVATE KEY-----\n${lines.join('\n')}\n-----END OPENSSH PRIVATE KEY-----';
}

/// The core's list of connections (issue #17) for fakes: profile.list,
/// profile.use, profile.remove, profile.accept that adds (or renews the
/// same network's), profile.state and profile.refresh of the active one,
/// with the events the core sends. Methods refuse with `vpn_running`
/// while [vpnOn] says the core's VPN runs, as the core does.
class FakeAccesses {
  FakeAccesses({List<Map<String, Object?>>? states, this.active = ''}) {
    for (final s in states ?? const <Map<String, Object?>>[]) {
      add(s);
    }
    if (active.isEmpty && ids.isNotEmpty) active = ids.first;
  }

  final List<String> ids = [];
  final Map<String, Map<String, Object?>> states = {};
  String active;
  FakeTransport? t;
  bool Function() vpnOn = () => false;

  /// The next profile.accept fails with this code (then clears).
  String? failNextAccept;

  /// The state the next profile.accept enrolls with.
  Map<String, Object?> Function(Map<String, dynamic> request) acceptState = (_) => profileJson();

  int _n = 0;

  String add(Map<String, Object?> state) {
    final id = 'a-${(++_n).toString().padLeft(12, '0')}';
    ids.add(id);
    states[id] = state;
    return id;
  }

  Map<String, Object?> list() => {
    'accesses': [
      for (final id in ids) {'id': id, 'active': id == active, 'added_at': '2026-12-18T10:00:00Z', 'state': states[id]},
    ],
    'active': active,
  };

  void _changed() {
    t?.emit('profile.changed', {'id': active, if (active.isNotEmpty) 'state': states[active]});
    t?.emit('profile.list_changed', {'active': active, 'ids': ids});
  }

  Map<String, FakeMethod> methods() => {
    'profile.list': (_) => list(),
    'profile.state': (_) => active.isEmpty ? throw FakeError('not_enrolled', 'no access') : states[active],
    'profile.refresh': (r) {
      final id = (r['id'] as String?) ?? active;
      if (!states.containsKey(id)) throw FakeError(id.isEmpty ? 'not_enrolled' : 'not_found', 'no such access');
      final s = {...states[id]!, 'updated_at': '2026-12-18T12:00:00Z'};
      states[id] = s;
      if (id == active) t?.emit('profile.changed', {'id': id, 'state': s});
      return s;
    },
    'profile.accept': (r) {
      if (vpnOn()) throw FakeError('vpn_running', 'stop the VPN first');
      if (failNextAccept != null) {
        final c = failNextAccept!;
        failNextAccept = null;
        throw FakeError(c, 'enroll failed');
      }
      final s = acceptState(r);
      final same = ids.where((id) => states[id]!['cluster_id'] == s['cluster_id']).firstOrNull;
      final id = same ?? add(s);
      states[id] = s;
      active = id;
      _changed();
      return s;
    },
    'profile.use': (r) {
      final id = r['id'] as String;
      if (!states.containsKey(id)) throw FakeError('not_found', 'no such access');
      if (id != active) {
        if (vpnOn()) throw FakeError('vpn_running', 'stop the VPN first');
        active = id;
        _changed();
      }
      return list();
    },
    'profile.remove': (r) {
      final id = r['id'] as String;
      if (!states.containsKey(id)) throw FakeError('not_found', 'no such access');
      if (id == active && vpnOn()) throw FakeError('vpn_running', 'stop the VPN first');
      ids.remove(id);
      states.remove(id);
      if (id == active) {
        active = ids.isEmpty ? '' : ids.first;
        _changed();
      } else {
        t?.emit('profile.list_changed', {'active': active, 'ids': ids});
      }
      return list();
    },
  };
}

/// A profile of another network.
Map<String, Object?> otherProfile(String id, String name, {String state = 'active'}) => {
  ...profileJson(state: state),
  'cluster_id': id,
  'cluster_name': name,
};
