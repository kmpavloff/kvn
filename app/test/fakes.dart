import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:kvn_app/core/transport.dart';
import 'package:kvn_app/platform.dart';

/// An error a fake method returns ([network]: the managed network the
/// call was about, as the core tags it).
class FakeError implements Exception {
  FakeError(this.code, [this.message = '', this.network = '', this.limit]);

  final String code;
  final String message;
  final String network;

  /// `limit` of a `limit_exceeded`.
  final Map<String, Object?>? limit;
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
        'error': {'code': e.code, 'message': e.message, 'limit': ?e.limit},
        if (e.network.isNotEmpty) 'network': e.network,
      });
    }
  }

  @override
  Stream<String> get events => _events.stream;
}

class FakePlatform implements PlatformServices, VpnServerSelector, AppSelector {
  FakePlatform({this.systemVpn = false, this.settingsDir = '', this.platformName = 'test'});

  /// [AppInfo.platform]: `android`, `macos`, or `test`.
  final String platformName;

  /// Where the UI settings are kept ('': not kept).
  final String settingsDir;

  String? link;
  final _links = StreamController<void>.broadcast();
  final List<String> shared = [];
  PickedFile? nextFile;

  /// The maxBytes of each pickFile call.
  final List<int> pickLimits = [];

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
    platform: platformName,
    os: 'Test OS',
    device: 'test',
    canScanQr: false,
    settingsDir: settingsDir,
    systemVpn: systemVpn,
  );

  @override
  Future<PickedFile?> pickFile({int maxBytes = 0}) async {
    pickLimits.add(maxBytes);
    return nextFile;
  }

  @override
  Future<String?> scanQr(String prompt) async => null;

  /// What saveText was given: (file name, text).
  final List<(String, String)> savedTexts = [];

  @override
  Future<bool> saveText(String fileName, String text, {String mimeType = 'text/plain'}) async {
    savedTexts.add((fileName, text));
    return true;
  }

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

  /// The apps installedApps lists (Android, per app).
  List<InstalledApp> apps = const [
    InstalledApp(package: 'org.example.bank', label: 'Bank'),
    InstalledApp(package: 'org.example.browser', label: 'Browser'),
    InstalledApp(package: 'org.example.chat', label: 'Chat'),
    InstalledApp(package: 'org.example.maps', label: 'Maps'),
  ];

  /// The packages appIcon was asked for, in order.
  final List<String> iconRequests = [];

  /// What vpnLockdown answers.
  bool? lockdown;

  @override
  Future<List<InstalledApp>> installedApps() async => apps;

  @override
  Future<Uint8List?> appIcon(String package, int size) async {
    iconRequests.add(package);
    return null;
  }

  @override
  Future<bool?> vpnLockdown() async => lockdown;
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

/// The core's per-app setting (routing.apps_get, routing.apps_set) with
/// its checks (`bad_request`, `apps_empty`) and the event
/// routing.apps_changed.
class FakeApps {
  FakeApps({this.mode = 'all', List<String>? packages}) : packages = packages ?? [];

  String mode;
  List<String> packages;
  FakeTransport? t;

  /// routing.apps_get answers this code instead (e.g. `storage_corrupt`).
  String? getError;

  Map<String, Object?> info() => {
    'mode': mode,
    'packages': packages,
    'limits': {'packages': 1000},
  };

  Map<String, FakeMethod> methods() => {
    'routing.apps_get': (_) {
      if (getError != null) throw FakeError(getError!, 'client: apps.json cannot be read');
      return info();
    },
    'routing.apps_set': (r) {
      final nextMode = r['mode'] as String? ?? mode;
      final next = r['packages'] == null ? packages : [for (final p in r['packages'] as List) '$p'];
      if (!['all', 'exclude', 'only'].contains(nextMode)) throw FakeError('bad_request', 'unknown apps mode');
      if (next.any((p) => !RegExp(r'^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$').hasMatch(p))) {
        throw FakeError('bad_request', 'not a package name');
      }
      if (nextMode == 'only' && next.isEmpty) throw FakeError('apps_empty', 'the mode "only" needs at least one app');
      mode = nextMode;
      packages = ({...next}.toList()..sort());
      getError = null;
      t?.emit('routing.apps_changed', {'mode': mode});
      return info();
    },
  };
}

/// A profile of another network.
Map<String, Object?> otherProfile(String id, String name, {String state = 'active'}) => {
  ...profileJson(state: state),
  'cluster_id': id,
  'cluster_name': name,
};

/// The core's split tunnelling of one connection (docs/CORE-API.md,
/// «Раздельное туннелирование») for fakes: routing.get, routing.set,
/// routing.parse, routing.export, routing.check, routing.presets and
/// routing.update with the core's codes (`bad_request` for an entry that
/// does not parse, `limit_exceeded` with the core's message and `limit`,
/// `list_invalid`, `url_refused`) and the events routing.changed,
/// routing.updating and routing.updated. Presets come from a snapshot
/// (ru-direct, ru-blocked) or after a download (ru-blocked-full,
/// ru-direct-ip); a list by
/// URL is "loading" until [finishDownloads].
class FakeRouting {
  FakeRouting({this.mode = 'network', this.id = 'a-000000000001', List<Map<String, Object?>>? rules})
    : rules = rules ?? [];

  /// The connection these settings belong to.
  final String id;
  String mode;
  List<Map<String, Object?>> rules;

  /// Lists as routing.get shows them (with counts of their stored file).
  List<Map<String, Object?>> lists = [];

  /// Stored files: their (domains, cidrs).
  final Map<String, (int, int)> files = {};
  int maxRules = 1000;
  FakeTransport? t;

  /// routing.get answers this code instead (e.g. `storage_corrupt`).
  String? getError;

  /// Older cores have no presets and no `actions`.
  bool presetsSupported = true;

  /// Downloaded content by preset ID or URL: (domains, cidrs); a URL in
  /// [failing] fails with that code.
  final Map<String, (int, int)> downloaded = {};
  final Map<String, String> failing = {};

  /// Lists (by ID) downloading now; lists marked stale.
  final Set<String> loading = {};
  final Set<String> stale = {};

  /// What the next routing.update reports per list (default: updated).
  Map<String, Map<String, Object?>> updateErrors = {};

  /// Fields routing.get shows for a list (by ID) over what it computes.
  final Map<String, Map<String, Object?>> overrides = {};

  /// The network's rules as routing.get shows them (`network`; null: the
  /// network sets none): `mode` and `lists` with `source`, `action`,
  /// `entries`... ([networkList] builds one); [networkUnreadable]: the
  /// network has rules this version cannot read.
  Map<String, Object?>? network;
  bool networkUnreadable = false;

  /// A list of the network's rules as routing.get shows it.
  static Map<String, Object?> networkList({
    required String id,
    String name = '',
    required String action,
    String? preset,
    String? host,
    List<String>? entries,
    int domains = 0,
    int cidrs = 0,
    String error = '',
  }) => {
    'id': id,
    'name': name,
    'action': action,
    'source': preset != null ? 'preset' : (host != null ? 'url' : 'inline'),
    'preset': ?preset,
    'host': ?host,
    'entries': ?entries,
    'domains': domains,
    'cidrs': cidrs,
    if (error.isNotEmpty) 'error': error,
  };

  List<Map<String, Object?>> get _networkLists => [
    for (final x in (network?['lists'] as List? ?? const [])) (x as Map).cast<String, Object?>(),
  ];

  static const snapshotAt = '2026-12-18T18:24:23Z';

  static final catalogue = <Map<String, Object?>>[
    {
      'id': 'ru-blocked',
      'action': 'proxy',
      'heavy': false,
      'snapshot_at': snapshotAt,
      'domains': 771,
      'cidrs': 929,
      'every_hours': 24,
      'hosts': ['community.antifilter.download', 'raw.githubusercontent.com'],
    },
    {
      'id': 'ru-blocked-full',
      'action': 'proxy',
      'heavy': true,
      'domains': 0,
      'cidrs': 0,
      'every_hours': 24,
      'hosts': ['raw.githubusercontent.com', 'antifilter.download'],
    },
    {
      'id': 'ru-direct',
      'action': 'direct',
      'heavy': false,
      'snapshot_at': snapshotAt,
      'domains': 930,
      'cidrs': 1130,
      'every_hours': 24,
      'hosts': ['raw.githubusercontent.com'],
    },
    {
      'id': 'ru-direct-ip',
      'action': 'direct',
      'heavy': false,
      'domains': 0,
      'cidrs': 0,
      'every_hours': 24,
      'hosts': ['raw.githubusercontent.com'],
    },
  ];

  static Map<String, Object?>? preset(String id) => catalogue.where((p) => p['id'] == id).firstOrNull;

  /// The content of a list: (domains, cidrs, snapshot) or null.
  (int, int, bool)? _content(Map<String, Object?> l) {
    final p = l['preset'] as String?;
    if (p != null) {
      if (downloaded[p] case (final d, final c)) return (d, c, false);
      final cat = preset(p)!;
      if (cat['snapshot_at'] != null) return (cat['domains'] as int, cat['cidrs'] as int, true);
      return null;
    }
    final u = l['url'] as String?;
    if (u != null) {
      if (downloaded[u] case (final d, final c)) return (d, c, false);
      return null;
    }
    final (d, c) = files[l['file']] ?? (0, 0);
    return (d, c, false);
  }

  Map<String, Object?> _listJson(Map<String, Object?> l) {
    final source = l['preset'] != null ? 'preset' : (l['url'] != null ? 'url' : 'file');
    final cont = _content(l);
    final enabled = l['enabled'] == true;
    final active = enabled && cont != null && effective != 'all';
    final fail = failing[l['url'] ?? l['preset']];
    return {
      ...l,
      'source': source,
      'domains': cont?.$1 ?? 0,
      'cidrs': cont?.$2 ?? 0,
      'active': active,
      if (enabled && cont == null) 'error': 'not_loaded',
      if (source != 'file' && cont != null) 'updated_at': cont.$3 ? snapshotAt : '2026-12-19T10:00:00Z',
      if (cont != null && cont.$3) 'snapshot': true,
      if (stale.contains(l['id'])) 'stale': true,
      if (loading.contains(l['id'])) 'loading': true,
      if (fail != null) 'update_error': {'code': fail, 'message': 'x', 'at': '2026-12-19T11:00:00Z'},
      ...?overrides[l['id']],
    };
  }

  bool _hasAction(String action) =>
      effective != 'all' &&
      (rules.any((r) => r['action'] == action) ||
          lists.any((l) => l['enabled'] == true && l['action'] == action && _content(l) != null) ||
          _networkLists.any((l) => l['action'] == action && l['error'] == null));

  /// Ends the downloads under way: their content arrives (or their
  /// failure), routing.updated.
  void finishDownloads({int domains = 3, int cidrs = 1}) {
    final res = <Map<String, Object?>>[];
    for (final l in lists) {
      if (!loading.contains(l['id'])) continue;
      final key = (l['url'] ?? l['preset']) as String;
      if (failing[key] case final code?) {
        res.add({
          'id': l['id'],
          'updated': false,
          'error': {'code': code, 'message': 'x'},
        });
      } else {
        downloaded[key] = (domains, cidrs);
        res.add({'id': l['id'], 'updated': true});
      }
    }
    loading.clear();
    t?.emit('routing.updated', {'id': id, 'lists': res});
  }

  String get effective {
    if (mode != 'network') return mode;
    final m = network?['mode'];
    return m == 'except' || m == 'only' ? m as String : 'all';
  }

  bool get direct => effective == 'only' || (effective == 'except' && _hasAction('direct'));

  Map<String, Object?> info() => {
    'id': id,
    'mode': mode,
    'mode_effective': effective,
    'network': network == null
        ? null
        : {
            'mode': network!['mode'] ?? '',
            'updated_at': '2026-12-19T09:00:00Z',
            'lists': [
              for (final l in _networkLists) {...l, 'active': effective != 'all' && l['error'] == null},
            ],
          },
    'network_unreadable': networkUnreadable,
    'device': {
      'rules': rules,
      'lists': [for (final l in lists) _listJson(l)],
    },
    if (presetsSupported) 'presets': catalogue,
    if (presetsSupported) 'actions': {'proxy': _hasAction('proxy'), 'direct': _hasAction('direct')},
    'totals': {'domains': rules.length, 'cidrs': 0, 'keywords': 0, 'regexps': 0},
    'limits': {
      'domains': 100000,
      'cidrs': 30000,
      'keywords': 256,
      'regexps': 32,
      'rules': maxRules,
      'lists': 16,
      'file_bytes': 8388608,
    },
    'direct': direct,
    'summary': {
      'mode': mode,
      'mode_effective': effective,
      'rules': rules.length,
      'lists': lists.length,
      'lists_active': lists.where((l) => l['enabled'] == true).length,
      'domains': rules.length,
      'cidrs': 0,
    },
  };

  static bool _validEntry(String e) => RegExp(r'^[a-z0-9.*:/\-]+$').hasMatch(e) && e.contains('.');

  static bool _isAddress(String e) => RegExp(r'^[0-9./]+$').hasMatch(e);

  /// A fake parse: entries with a dot, the rest skipped.
  static (int, int, int) _parse(String text) {
    var d = 0, c = 0, skipped = 0;
    for (final raw in text.split('\n')) {
      final line = raw.trim();
      if (line.isEmpty || line.startsWith('#')) continue;
      if (!_validEntry(line)) {
        skipped++;
      } else if (_isAddress(line)) {
        c++;
      } else {
        d++;
      }
    }
    if (d + c == 0 || skipped > d + c) throw FakeError('list_invalid', 'routing: list not recognised');
    return (d, c, skipped);
  }

  void _checkId(Map<String, dynamic> r) {
    final want = r['id'] as String?;
    if (want != null && want.isNotEmpty && want != id) throw FakeError('not_found', 'no such access');
  }

  Map<String, FakeMethod> methods() => {
    'routing.get': (r) {
      _checkId(r);
      if (getError != null) throw FakeError(getError!, 'client: routing.json is damaged');
      return info();
    },
    'routing.set': (r) {
      _checkId(r);
      final nextMode = r['mode'] as String? ?? mode;
      final nextRules = r['rules'] == null
          ? rules
          : [for (final x in r['rules'] as List) (x as Map).cast<String, Object?>()];
      for (final (i, x) in nextRules.indexed) {
        if (!_validEntry('${x['entry']}')) throw FakeError('bad_request', 'entry ${i + 1}: bad name in entry');
      }
      if (nextRules.length > maxRules) {
        throw FakeError(
          'limit_exceeded',
          '${nextRules.length} entries in my sites, more than the limit of $maxRules',
          '',
          {'what': 'rules', 'value': nextRules.length, 'max': maxRules},
        );
      }
      var nextLists = lists;
      if (r['lists'] != null) {
        nextLists = [];
        for (final x in r['lists'] as List) {
          final l = (x as Map).cast<String, Object?>();
          if (l['preset'] != null) {
            final cat = preset(l['preset'] as String);
            if (cat == null) throw FakeError('bad_request', 'no such preset');
            nextLists.add({
              'id': l['id'] ?? l['preset'],
              'action': l['action'] ?? cat['action'],
              'enabled': l['enabled'] == true,
              'preset': l['preset'],
            });
            continue;
          }
          if (l['url'] != null) {
            final u = l['url'] as String;
            if (!u.startsWith('https://') || u.contains('192.168.') || u.contains('localhost')) {
              throw FakeError('url_refused', 'list 1: URL not allowed: not https');
            }
            nextLists.add({
              'id': l['id'],
              'name': l['name'] ?? Uri.parse(u).host,
              'action': l['action'],
              'enabled': l['enabled'] == true,
              'url': u,
              'format': ?l['format'],
            });
            continue;
          }
          var file = l['file'] as String? ?? '';
          if (l['text'] != null) {
            final (d, c, _) = _parse(l['text'] as String);
            file = 'f${files.length + 1}'.padRight(64, '0');
            files[file] = (d, c);
          } else if (!files.containsKey(file)) {
            throw FakeError('bad_request', 'no stored file');
          }
          final (d, c) = files[file]!;
          nextLists.add({
            'id': l['id'],
            'name': l['name'] ?? '',
            'action': l['action'],
            'enabled': l['enabled'] == true,
            'file': file,
            'domains': d,
            'cidrs': c,
          });
        }
      }
      mode = nextMode;
      rules = nextRules;
      lists = nextLists;
      t?.emit('routing.changed', {'id': id});
      // Enabled lists without content start downloading.
      final fresh = [
        for (final l in lists)
          if (l['enabled'] == true && l['file'] == null && _content(l) == null && !loading.contains(l['id']))
            l['id'] as String,
      ];
      if (fresh.isNotEmpty) {
        loading.addAll(fresh);
        t?.emit('routing.updating', {'id': id, 'lists': fresh});
      }
      return info();
    },
    'routing.presets': (_) => {'presets': catalogue, 'notice': 'Sources of the kvn presets\n\nMIT License'},
    'routing.update': (r) {
      final op = r['operation_id'] as String;
      final res = [
        for (final l in lists)
          if (l['enabled'] == true && l['file'] == null)
            {'id': l['id'], 'updated': updateErrors[l['id']] == null, 'error': ?updateErrors[l['id']]},
      ];
      scheduleMicrotask(() {
        t?.emit('operation.done', {
          'operation_id': op,
          'method': 'routing.update',
          'result': {'id': id, 'lists': res},
        });
        if (res.isNotEmpty) t?.emit('routing.updated', {'id': id, 'lists': res});
      });
      return {'operation_id': op};
    },
    'routing.parse': (r) {
      final (d, c, skipped) = _parse(r['text'] as String);
      return {
        'format': c > 0 && d == 0 ? 'cidrs' : 'domains',
        'domains': d,
        'cidrs': c,
        'keywords': 0,
        'regexps': 0,
        'skipped': skipped,
        'includes': 0,
        'samples': <String>[],
      };
    },
    'routing.export': (r) {
      _checkId(r);
      final b = StringBuffer('# kvn: my sites\n');
      var last = '';
      for (final x in rules) {
        if (x['action'] != last) b.write('# ${x['action']}\n');
        last = x['action'] as String;
        b.write('${x['entry']}\n');
      }
      return {'text': b.toString()};
    },
    'routing.check': (r) {
      _checkId(r);
      final q = (r['query'] as String).trim().toLowerCase();
      if (!_validEntry(q)) throw FakeError('bad_request', 'query: not a name, address or URL');
      final ip = _isAddress(q);
      if (ip && q.startsWith('192.168.')) {
        return {
          'query': q,
          'kind': 'ip',
          'action': 'direct',
          'via': 'lan',
          'entry': '192.168.0.0/16',
          'by_name': false,
        };
      }
      if (effective != 'all') {
        // The network's inline lists decide their entries (after the
        // device's own rules; good enough for a fake).
        for (final l in _networkLists) {
          if ((l['entries'] as List? ?? const []).contains(q) && !rules.any((x) => x['entry'] == q)) {
            return {
              'query': q,
              'kind': ip ? 'ip' : 'domain',
              'action': l['action'],
              'via': 'network_list',
              'list': l['id'],
              'name': l['name'],
              'entry': ip ? q : 'domain:$q',
              'by_name': !ip,
            };
          }
        }
        // A preset decides "rutracker.org" (by name) and 203.0.113.9 (by
        // address) when it is on.
        for (final l in lists) {
          if (l['preset'] == null || l['enabled'] != true) continue;
          if (q == '77.88.55.60' && l['preset'] == 'ru-direct-ip') {
            return {
              'query': q,
              'kind': 'ip',
              'action': 'direct',
              'via': 'device_list',
              'list': l['id'],
              'preset': l['preset'],
              'entry': '77.88.0.0/18',
              'by_name': false,
            };
          }
          if (q == 'rutracker.org' && (l['preset'] as String).startsWith('ru-blocked')) {
            return {
              'query': q,
              'kind': 'domain',
              'action': 'proxy',
              'via': 'device_list',
              'list': l['id'],
              'preset': l['preset'],
              'entry': 'domain:rutracker.org',
              'by_name': true,
            };
          }
        }
        for (final x in rules) {
          if (x['entry'] == q) {
            return {
              'query': q,
              'kind': ip ? 'ip' : 'domain',
              'action': x['action'],
              'via': 'device_rule',
              'entry': ip ? q : 'domain:$q',
              'by_name': !ip,
            };
          }
        }
      }
      return {
        'query': q,
        'kind': ip ? 'ip' : 'domain',
        'action': effective == 'only' ? 'direct' : 'proxy',
        'via': 'default',
        'by_name': false,
      };
    },
  };
}

/// The network's rules for its admin (cluster.routing_get,
/// cluster.routing_set) with the core's codes: `bad_request` for an entry
/// that does not parse or an unknown preset, `url_refused`,
/// `limit_exceeded`; a save answers with its delivery; [notDelivered]
/// makes the next save fail with `not_delivered` (saved locally).
class FakeNetworkRules {
  FakeNetworkRules({this.mode = '', List<Map<String, Object?>>? lists, List<Map<String, Object?>>? servers})
    : lists = lists ?? [],
      servers =
          servers ??
          [
            {'name': 'vps1', 'node_id': 'n1', 'routing': true},
          ];

  String mode;
  List<Map<String, Object?>> lists;
  List<Map<String, Object?>> servers;
  bool exists = false;
  bool unreadable = false;
  bool notDelivered = false;
  int maxEntries = 2000;
  FakeTransport? t;

  /// How many servers got the last save.
  int get delivered => servers.where((s) => s['routing'] != null).length;

  Map<String, Object?> info({bool delivery = false}) => {
    'routing': exists
        ? {'mode': mode, 'lists': lists, 'updated_at': '2026-12-19T09:00:00Z', 'author': 'abcdef0123456789'}
        : null,
    'unreadable': unreadable,
    'servers': servers,
    'presets': FakeRouting.catalogue,
    'limits': {'lists': 16, 'entries': maxEntries, 'bytes': 65536},
    if (delivery) 'delivery': {'delivered': delivered, 'servers': servers.length},
  };

  Map<String, FakeMethod> methods() => {
    'cluster.routing_get': (_) => info(),
    'cluster.routing_set': (r) {
      if (r['clear'] == true) {
        mode = '';
        lists = [];
        exists = false;
        return info(delivery: true);
      }
      final nextMode = r['mode'] as String? ?? mode;
      var next = lists;
      if (r['lists'] != null) {
        next = [];
        var entries = 0;
        for (final x in r['lists'] as List) {
          final l = (x as Map).cast<String, Object?>();
          if (l['preset'] != null) {
            final cat = FakeRouting.preset(l['preset'] as String);
            if (cat == null) throw FakeError('bad_request', 'no such preset');
            next.add({
              'id': l['id'] ?? l['preset'],
              'action': l['action'] ?? cat['action'],
              'source': 'preset',
              'preset': l['preset'],
            });
          } else if (l['url'] != null) {
            final u = l['url'] as String;
            if (!u.startsWith('https://') || u.contains('192.168.') || u.contains('localhost')) {
              throw FakeError('url_refused', 'list 1: URL not allowed: not https');
            }
            next.add({
              'id': l['id'],
              'name': l['name'] ?? Uri.parse(u).host,
              'action': l['action'],
              'source': 'url',
              'url': u,
            });
          } else {
            final es = [for (final e in l['entries'] as List) e as String];
            for (final e in es) {
              if (!RegExp(r'^[a-z0-9.*:/\-]+$').hasMatch(e) || !e.contains('.') || e.endsWith('.local')) {
                throw FakeError('bad_request', 'list: bad name in entry');
              }
            }
            entries += es.length;
            next.add({
              'id': l['id'],
              'name': l['name'] ?? '',
              'action': l['action'],
              'source': 'inline',
              'entries': es,
              'domains': es.length,
              'cidrs': 0,
            });
          }
        }
        if (entries > maxEntries) {
          throw FakeError('limit_exceeded', '$entries entries, more than the limit of $maxEntries', '', {
            'what': 'entries',
            'value': entries,
            'max': maxEntries,
          });
        }
      }
      mode = nextMode;
      lists = next;
      exists = mode.isNotEmpty || lists.isNotEmpty;
      unreadable = false;
      if (notDelivered) {
        notDelivered = false;
        throw FakeError('not_delivered', 'no server received the change; it is saved locally');
      }
      return info(delivery: true);
    },
  };
}
