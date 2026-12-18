// Screenshots of the main screens (lib/ui/theme.dart), light and dark, on a
// phone-sized surface in Russian, with real fonts. Skipped unless an output
// directory is given:
//
//   flutter test test/theme_screens_test.dart --dart-define=KVN_SCREENSHOTS=/some/dir
//
// Writes <dir>/<light|dark>/NN-name.png and <dir>/sheet.png (all screens
// side by side, light row above dark row); the macOS screens in a wide
// window (_desktop) only as files, <dir>/<light|dark>/mac-NN-name.png.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/core/models.dart';
import 'package:kvn_app/platform.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:kvn_app/ui/add_server.dart';
import 'package:kvn_app/ui/new_device.dart';
import 'package:kvn_app/ui/recover.dart';
import 'package:kvn_app/ui/root.dart';
import 'package:kvn_app/ui/server_upgrade.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

const _out = String.fromEnvironment('KVN_SCREENSHOTS');

/// The phone: logical size and pixel ratio of the pictures.
const _size = Size(390, 844);
const _ratio = 2.0;

final _boundary = GlobalKey();

const _symbols = '/System/Library/Fonts/Supplemental/Arial Unicode.ttf';

String _flutterRoot() {
  final env = Platform.environment['FLUTTER_ROOT'];
  if (env != null && env.isNotEmpty) return env;
  // <root>/bin/cache/artifacts/engine/<platform>/flutter_tester
  var dir = File(Platform.resolvedExecutable).parent;
  for (var i = 0; i < 5; i++) {
    dir = dir.parent;
  }
  return dir.path;
}

/// Roboto (what Android shows), Material icons and a monospace face from
/// the Flutter SDK; without them tests draw every glyph as a box.
Future<void> _loadFonts() async {
  final root = _flutterRoot();
  final material = '$root/bin/cache/artifacts/material_fonts';
  final mono = '$root/bin/cache/dart-sdk/bin/resources/devtools/assets/fonts/Roboto_Mono';
  Future<void> load(String family, List<String> files) async {
    final loader = FontLoader(family);
    for (final f in files) {
      final file = File(f);
      if (!file.existsSync()) throw StateError('font not found: $f');
      loader.addFont(Future.value(ByteData.sublistView(file.readAsBytesSync())));
    }
    await loader.load();
  }

  await load('Roboto', [
    for (final w in ['Light', 'Regular', 'Medium', 'Bold']) '$material/Roboto-$w.ttf',
  ]);
  await load('MaterialIcons', ['$material/MaterialIcons-Regular.otf']);
  await load('monospace', ['$mono/RobotoMono-Regular.ttf']);
  // Glyphs Roboto lacks (arrows) from a system font, if there is one
  // (macOS); the test engine has no fallback of its own.
  if (File(_symbols).existsSync()) await load('Symbols', [_symbols]);
}

Map<String, FakeMethod> _base() => {
  'vpn.state': (_) => {'state': 'stopped'},
  'core.version': (_) => {'version': '0.1.0', 'xray_core': '26.11.9', 'xray_node': '26.11.9', 'api': 1},
};

String _iso(DateTime t) => t.toUtc().toIso8601String();

Map<String, Object?> _profile({String state = 'active', String reason = ''}) => {
  ...profileJson(state: state, reason: reason, used: 12400000000, quota: 50000000000),
  'cluster_name': 'Семья',
  'client_name': 'Мама',
  'device_name': 'Телефон',
  'nodes': [
    {'id': 'n1', 'name': 'Амстердам', 'address': '203.0.113.5'},
  ],
};

Map<String, Object?> _person(String id, String name, String status, int devices, int used, int quota) => {
  'id': id,
  'name': name,
  'status': status,
  'devices': devices,
  'max_devices': 3,
  'quota_bytes': quota,
  'expires_at': null,
  'policy_missing': false,
  'used_bytes': used,
  'period': '2026-12',
};

Map<String, FakeMethod> _admin() => {
  ..._base(),
  'cluster.state': (_) => {...clusterJson(initialized: true, servers: 1), 'name': 'Семья'},
  'profile.state': (_) => throw FakeError('not_enrolled', 'no invite accepted'),
  'client.list': (_) => {
    'clients': [
      _person('c-1', 'Мама', 'active', 2, 12400000000, 50000000000),
      _person('c-2', 'Папа', 'active', 1, 3100000000, 0),
      _person('c-3', 'Аня', 'paused', 2, 41800000000, 50000000000),
      _person('c-4', 'Бабушка', 'active', 1, 800000000, 20000000000),
      _person('c-5', 'Гость', 'revoked', 0, 0, 0),
    ],
  },
  'device.list': (_) => {
    'devices': [
      {
        'id': 'd-1',
        'name': 'Телефон',
        'client_id': 'c-1',
        'type': 'app',
        'created_at': '2026-11-01T00:00:00Z',
        'enrolled_at': '2026-11-02T00:00:00Z',
        'allowed': true,
      },
      {
        'id': 'd-2',
        'name': 'Ноутбук',
        'client_id': 'c-1',
        'type': 'app',
        'created_at': _iso(DateTime.now()),
        'invite_expires_at': _iso(DateTime.now().add(const Duration(days: 2))),
        'allowed': true,
      },
      {'id': 'd-3', 'name': 'Роутер дома', 'client_id': 'c-1', 'type': 'router', 'allowed': true},
    ],
  },
  'usage.list': (_) => {
    'period': '2026-12',
    'rows': [
      {'client_id': 'c-1', 'device_id': 'd-1', 'node': 'n1', 'up': 900000000, 'down': 8700000000},
      {'client_id': 'c-1', 'device_id': 'd-3', 'node': 'n1', 'up': 300000000, 'down': 2500000000},
    ],
  },
  'server.list': (_) => {'servers': []},
  'server.add': (r) => {'operation_id': r['operation_id']},
};

Map<String, FakeMethod> _client({String state = 'active', String reason = ''}) => {
  ..._base(),
  'cluster.state': (_) => clusterJson(),
  'profile.state': (_) => _profile(state: state, reason: reason),
};

/// A client with the tunnel up in this app's core (Android) and the link
/// to the server in [link] (`vpn.link`).
Map<String, FakeMethod> _tunnel(String link) {
  final vpn = {
    'state': 'running',
    'mode': 'tun',
    'link': link,
    'stats': {'uplink': 48200000, 'downlink': 912000000},
  };
  return {..._client(), 'vpn.state': (_) => vpn, 'vpn.check': (_) => vpn, 'vpn.monitor': (_) => {}};
}

const _cities = [('n1', 'Амстердам'), ('n2', 'Франкфурт'), ('n3', 'Хельсинки')];

/// A client of a cluster with [nodes] servers, the tunnel up in this app's
/// core on [current] (an index into [_cities]) with the link in [link];
/// [pinned]: the user chose it; [from]: it got there by an automatic
/// switch from that server.
Map<String, FakeMethod> _servers({int nodes = 2, int current = 0, String link = 'up', bool pinned = false, int? from}) {
  final cities = _cities.take(nodes).toList();
  final cur = cities[current];
  final vpn = {
    'state': 'running',
    'mode': 'tun',
    'link': link,
    'server': {
      'id': 'vless:${cur.$1}',
      'name': cur.$2,
      'pinned': pinned,
      'reason': from != null ? 'failover' : (pinned ? 'user' : 'start'),
      if (from != null) 'from_id': 'vless:${cities[from].$1}',
      if (from != null) 'from_name': cities[from].$2,
      'since': _iso(DateTime.now()),
    },
    'stats': {'uplink': 48200000, 'downlink': 912000000},
  };
  return {
    ..._client(),
    'profile.state': (_) => {
      ..._profile(),
      'nodes': [
        for (final c in cities) {'id': c.$1, 'name': c.$2, 'address': '203.0.113.5'},
      ],
    },
    'vpn.state': (_) => vpn,
    'vpn.check': (_) => vpn,
    'vpn.monitor': (_) => {},
    'vpn.servers': (r) {
      final probe = r['probe'] == true;
      return {
        'pinned': pinned ? 'vless:${cur.$1}' : '',
        'servers': [
          for (final (i, c) in cities.indexed)
            {
              'id': 'vless:${c.$1}',
              'name': c.$2,
              'state': !probe || i == 2 ? 'unknown' : (i == current ? 'up' : 'down'),
              'latency_ms': probe && i == current ? 45 : 0,
              'current': i == current,
            },
        ],
      };
    },
  };
}

Future<(FakeTransport, FakePlatform)> _pump(
  WidgetTester tester,
  Map<String, FakeMethod> methods, {
  FakePlatform? platform,
}) async {
  final t = FakeTransport(methods);
  final p = platform ?? FakePlatform(systemVpn: true);
  final c = AppController(core: KvnCore(t), platform: p);
  await c.start();
  c.localeValue.value = const Locale('ru');
  await tester.pumpWidget(
    RepaintBoundary(
      key: _boundary,
      child: KvnApp(controller: c, fontFallback: const ['Symbols']),
    ),
  );
  await tester.pumpAndSettle();
  return (t, p);
}

Future<void> _push(WidgetTester tester, Widget screen, {bool settle = true}) async {
  rootNavigatorKey.currentState!.push(MaterialPageRoute<void>(builder: (_) => screen));
  if (settle) {
    await tester.pumpAndSettle();
  } else {
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
  }
}

/// The admin's three servers (docs/M3.md 6.5): one in sync, one that does
/// not answer (its state from a neighbour's report), one with an outdated
/// agent.
Map<String, FakeMethod> _fleet() {
  final now = DateTime.now().toUtc();
  Map<String, Object?> server(String name, String ip, {String status = 'active'}) => {
    'name': name,
    'host': ip,
    'ssh_port': 22,
    'node_id': 'n-$ip',
    'status': status,
    'address': ip,
    'vless_port': 443,
    'sni': 'www.samsung.com',
    'host_key': 'SHA256:Qm9vZ3JhcGhpdGVLZXk1234abcd',
    'managed': true,
  };
  Map<String, Object?> peer(String name, {int ago = 12}) => {
    'node_id': 'n-$name',
    'name': name,
    'last_sync': _iso(now.subtract(Duration(seconds: ago))),
    'in_sync': true,
    'error': '',
  };
  Map<String, Object?> health({List<Map<String, Object?>> peers = const [], String version = '0.1.0'}) => {
    'node_id': 'n',
    'agent_version': version,
    'xray_version': '26.11.9',
    'xray_running': true,
    'xray_users': 6,
    'cpu_percent': 4.0,
    'mem_used': 310000000,
    'mem_total': 1000000000,
    'disk_used': 4200000000,
    'disk_total': 20000000000,
    'uptime_sec': 12 * 86400,
    'time': _iso(now),
    'peers': peers,
  };
  final statuses = [
    {
      'name': 'Амстердам',
      'health': health(peers: [peer('Франкфурт'), peer('Хельсинки', ago: 25)]),
    },
    {
      'name': 'Франкфурт',
      'problem': 'unreachable',
      'error': 'dial tcp 198.51.100.7:22: i/o timeout',
      'health': {
        ...health(peers: [peer('Амстердам', ago: 50)]),
        'via': {
          'node_id': 'n-1',
          'name': 'Амстердам',
          'report_time': _iso(now.subtract(const Duration(seconds: 40))),
          'age_sec': 40,
        },
      },
    },
    {
      'name': 'Хельсинки',
      'outdated': true,
      'health': health(peers: [peer('Амстердам')], version: '0.0.9'),
    },
  ];
  return {
    ..._admin(),
    'cluster.state': (_) => {...clusterJson(initialized: true, servers: 3), 'name': 'Семья'},
    'server.list': (_) => {
      'servers': [
        server('Амстердам', '203.0.113.5'),
        server('Франкфурт', '198.51.100.7'),
        server('Хельсинки', '192.0.2.44', status: 'retiring'),
      ],
    },
    'server.status': (r) => {
      'servers': [
        for (final st in statuses)
          if (r['name'] == null || st['name'] == r['name']) st,
      ],
    },
    'server.upgrade': (r) => {'operation_id': r['operation_id']},
  };
}

Future<void> _openServers(WidgetTester tester) async {
  await _pump(tester, _fleet());
  await tester.tap(find.text('Серверы').last);
  await tester.pumpAndSettle();
}

/// Every screen: a file name and how to get there.
/// Split tunnelling of the scenes: everything except a bank and a list.
FakeRouting _routing() => FakeRouting(
  mode: 'except',
  rules: [
    {'entry': 'bank.example.ru', 'action': 'direct'},
    {'entry': 'gosuslugi.example.ru', 'action': 'direct'},
  ],
);

/// Presets and a list by link (step M5.3): everything except Russian
/// sites, with the blocked list and the user's own list by link.
FakeRouting _routingLists() {
  final r = FakeRouting(
    mode: 'except',
    rules: [
      {'entry': 'bank.example.ru', 'action': 'direct'},
    ],
  );
  r.lists = [
    {
      'id': 'url-1',
      'name': 'Мой список',
      'action': 'proxy',
      'enabled': true,
      'url': 'https://lists.example.org/blocked.txt',
    },
    {'id': 'ru-blocked', 'action': 'proxy', 'enabled': true, 'preset': 'ru-blocked'},
    {'id': 'ru-direct', 'action': 'direct', 'enabled': true, 'preset': 'ru-direct'},
  ];
  r.downloaded['https://lists.example.org/blocked.txt'] = (1180, 24);
  return r;
}

/// The network's rules on a device (step M5.4): the device follows the
/// network ("everything except"), with the network's sites, a preset and
/// a list by link.
FakeRouting _routingNetwork() => FakeRouting()
  ..network = {
    'mode': 'except',
    'lists': [
      FakeRouting.networkList(
        id: 'sites-proxy',
        name: 'Сайты через VPN',
        action: 'proxy',
        entries: ['work.example.com', 'mail.example.org'],
        domains: 2,
      ),
      FakeRouting.networkList(
        id: 'url-1',
        name: 'Заблокированное',
        action: 'proxy',
        host: 'lists.example.org',
        domains: 1180,
        cidrs: 24,
      ),
      FakeRouting.networkList(id: 'ru-direct', action: 'direct', preset: 'ru-direct', domains: 930, cidrs: 1130),
    ],
  };

/// The network's rules for its admin: everything except Russian sites, a
/// bank's site and a list by link; one server not updated yet.
FakeNetworkRules _networkRules() => FakeNetworkRules(
  mode: 'except',
  lists: [
    {
      'id': 'sites-direct',
      'name': 'Сайты напрямую',
      'action': 'direct',
      'source': 'inline',
      'entries': ['bank.example.ru', 'gosuslugi.example.ru'],
    },
    {
      'id': 'url-1',
      'name': 'Заблокированное',
      'action': 'proxy',
      'source': 'url',
      'url': 'https://lists.example.org/blocked.txt',
    },
    {'id': 'ru-direct', 'action': 'direct', 'source': 'preset', 'preset': 'ru-direct'},
  ],
  servers: [
    {'name': 'Амстердам', 'node_id': 'n1', 'routing': true},
    {'name': 'Франкфурт', 'node_id': 'n2', 'routing': false},
  ],
)..exists = true;

final _screens = <(String, Future<void> Function(WidgetTester))>[
  ('01-connection-off', (tester) async => _pump(tester, _client())),
  (
    '02-connection-on',
    (tester) async {
      final platform = FakePlatform(systemVpn: true)
        ..vpnStateResponse =
            '{"result":{"state":"running","mode":"tun","stats":{"uplink":48200000,"downlink":912000000}}}';
      await _pump(tester, _client(), platform: platform);
    },
  ),
  ('03-connection-checking', (tester) async => _pump(tester, _tunnel('checking'))),
  ('04-connection-nolink', (tester) async => _pump(tester, _tunnel('down'))),
  (
    '05-connection-paused',
    (tester) async {
      final (_, p) = await _pump(tester, _client(state: 'paused', reason: 'client_paused'));
      p.notice(const VpnNotice('access_lost', state: 'paused', reason: 'client_paused'));
      await tester.pumpAndSettle();
    },
  ),
  ('04b-connection-servers', (tester) async => _pump(tester, _servers())),
  (
    '04c-servers-sheet',
    (tester) async {
      await _pump(tester, _servers(nodes: 3));
      await tester.ensureVisible(find.byKey(const Key('connection.server')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('connection.server')));
      await tester.pumpAndSettle();
    },
  ),
  ('04d-connection-failover', (tester) async => _pump(tester, _servers(current: 1, from: 0))),
  ('04e-nolink-automatic', (tester) async => _pump(tester, _servers(link: 'down'))),
  ('04f-nolink-pinned', (tester) async => _pump(tester, _servers(link: 'down', pinned: true))),
  (
    '04g-connection-split',
    (tester) async {
      final platform = FakePlatform(systemVpn: true)
        ..vpnStateResponse =
            '{"result":{"state":"running","mode":"tun","stats":{"uplink":48200000,"downlink":912000000,'
            '"direct_uplink":3100000,"direct_downlink":120000000}}}';
      await _pump(tester, {..._client(), ..._routing().methods()}, platform: platform);
    },
  ),
  (
    '04h-routing',
    (tester) async {
      await _pump(tester, {..._client(), ..._routing().methods()});
      await tester.ensureVisible(find.byKey(const Key('connection.routing')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('connection.routing')));
      await tester.pumpAndSettle();
    },
  ),
  (
    '04j-routing-presets',
    (tester) async {
      await _pump(tester, {..._client(), ..._routingLists().methods()});
      await tester.ensureVisible(find.byKey(const Key('connection.routing')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('connection.routing')));
      await tester.pumpAndSettle();
      // The ready-made lists and the list by link at the top.
      final top = tester.getTopLeft(find.byKey(const Key('routing.preset.ru-direct'))).dy;
      await tester.drag(find.byType(ListView).last, Offset(0, 140 - top));
      await tester.pumpAndSettle();
    },
  ),
  (
    '04k-routing-links',
    (tester) async {
      await _pump(tester, {..._client(), ..._routingLists().methods()});
      await tester.ensureVisible(find.byKey(const Key('connection.routing')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('connection.routing')));
      await tester.pumpAndSettle();
      // Further down: my sites and the list by link.
      final top = tester.getTopLeft(find.byKey(const Key('routing.preset.ru-direct'))).dy;
      await tester.drag(find.byType(ListView).last, Offset(0, 140 - top - 700));
      await tester.pumpAndSettle();
    },
  ),
  (
    '04l-routing-network',
    (tester) async {
      await _pump(tester, {..._client(), ..._routingNetwork().methods()});
      await tester.ensureVisible(find.byKey(const Key('connection.routing')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('connection.routing')));
      await tester.pumpAndSettle();
      // The mode "as the network sets" and the network's lists.
      final top = tester.getTopLeft(find.byKey(const Key('routing.mode.network'))).dy;
      await tester.drag(find.byType(ListView).last, Offset(0, 100 - top));
      await tester.pumpAndSettle();
    },
  ),
  (
    '04i-apps',
    (tester) async {
      final platform = FakePlatform(systemVpn: true, platformName: 'android')
        ..vpnStateResponse = '{"result":{"state":"running","mode":"tun"}}';
      await _pump(tester, {
        ..._client(),
        ..._routing().methods(),
        ...FakeApps(mode: 'exclude', packages: ['org.example.bank']).methods(),
      }, platform: platform);
      await tester.ensureVisible(find.byKey(const Key('connection.routing')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('connection.routing')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byKey(const Key('routing.apps')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('routing.apps')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byKey(const Key('apps.mode.only')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('apps.mode.only')));
      await tester.pumpAndSettle();
    },
  ),
  (
    '06-welcome',
    (tester) async => _pump(tester, {
      ..._base(),
      'cluster.state': (_) => clusterJson(),
      'profile.state': (_) => throw FakeError('not_enrolled', 'no invite accepted'),
    }),
  ),
  ('06b-recover-intro', (tester) async => _recover(tester)),
  (
    '06c-recover-servers',
    (tester) async {
      await _recover(tester);
      await tester.tap(find.byKey(const Key('recover.continue')));
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('recover.0.host')), '203.0.113.5');
      await tester.enterText(find.byKey(const Key('recover.0.password')), 'password');
      await tester.ensureVisible(find.byKey(const Key('recover.add')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('recover.add')));
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('recover.1.host')), '198.51.100.7');
      FocusManager.instance.primaryFocus?.unfocus();
      await tester.pumpAndSettle();
      // The first server's card and the start of the second.
      await tester.drag(find.byType(SingleChildScrollView).first, const Offset(0, -260));
      await tester.pumpAndSettle();
    },
  ),
  (
    '06d-recover-running',
    (tester) async {
      final (t, id) = await _recoverRun(tester);
      _recoverLogin(t, id, 'Амстердам');
      t.emit('operation.progress', {'operation_id': id, 'step': _rstep('Франкфурт', 'connect', 'running')});
      t.emit('operation.progress', {
        'operation_id': id,
        'log': 'trusting host key SHA256:Qm9vZ3JhcGhpdGVLZXk1234abcd on first use',
      });
      t.emit('operation.progress', {
        'operation_id': id,
        'step': _rstep('Франкфурт', 'connect', 'done', 'connect.root', {'address': '198.51.100.7:22'}),
      });
      t.emit('operation.progress', {'operation_id': id, 'step': _rstep('Франкфурт', 'root-access', 'running')});
      await _settle(tester);
    },
  ),
  (
    '06e-recover-done',
    (tester) async {
      final (t, id) = await _recoverRun(tester);
      for (final s in ['Амстердам', 'Франкфурт']) {
        _recoverLogin(t, id, s);
      }
      for (final s in ['Амстердам', 'Франкфурт']) {
        t.emit('operation.progress', {'operation_id': id, 'step': _rstep(s, 'reroot', 'done', 'reroot.done')});
      }
      await tester.pump();
      _recovered = 2;
      t.emit('operation.done', {
        'operation_id': id,
        'method': 'cluster.recover',
        'result': {
          'cluster_id': 'new',
          'old_cluster_id': 'old',
          'cluster_name': 'Семья',
          'servers': [
            {'name': 'Амстердам', 'host': 'Амстердам', 'node_id': 'n1', 'already': false},
            {'name': 'Франкфурт', 'host': 'Франкфурт', 'node_id': 'n2', 'already': false},
          ],
          'removed_ssh_keys': 2,
          'other_servers': 1,
          'others': ['Хельсинки'],
        },
      });
      await _settle(tester);
    },
  ),
  (
    '06f-recover-one-server',
    (tester) async {
      final (t, id) = await _recoverRun(tester, servers: 1);
      _recoverLogin(t, id, 'Амстердам');
      t.emit('operation.progress', {'operation_id': id, 'step': _rstep('Амстердам', 'reroot', 'done', 'reroot.done')});
      await tester.pump();
      _recovered = 1;
      t.emit('operation.done', {
        'operation_id': id,
        'method': 'cluster.recover',
        'result': {
          'cluster_name': 'Семья',
          'servers': [
            {'name': 'Амстердам', 'host': 'Амстердам', 'node_id': 'n1', 'already': false},
          ],
          'others': ['Франкфурт', 'Хельсинки'],
        },
      });
      await _settle(tester);
    },
  ),
  (
    '06g-recover-failed',
    (tester) async {
      final (t, id) = await _recoverRun(tester);
      _recoverLogin(t, id, 'Амстердам');
      t.emit('operation.progress', {'operation_id': id, 'step': _rstep('Франкфурт', 'connect', 'running')});
      t.emit('operation.progress', {
        'operation_id': id,
        'step': _rstep('Франкфурт', 'connect', 'failed', 'connect.root_password_rejected'),
      });
      await tester.pump();
      t.emit('operation.failed', {
        'operation_id': id,
        'method': 'cluster.recover',
        'error': {'code': 'ssh_auth_failed', 'message': 'Франкфурт: ssh: unable to authenticate'},
      });
      await _settle(tester);
    },
  ),
  ('07-people', (tester) async => _pump(tester, _admin())),
  (
    '08-person',
    (tester) async {
      await _pump(tester, _admin());
      await tester.tap(find.byKey(const Key('client.Мама')));
      await tester.pumpAndSettle();
    },
  ),
  (
    '09-invite',
    (tester) async {
      await _pump(tester, _admin());
      await _push(
        tester,
        InviteResultScreen(
          deviceName: 'Ноутбук',
          clientName: 'Мама',
          invite: InviteLink.fromJson({
            'device_id': 'd-2',
            'link': testInvite,
            'expires_at': _iso(DateTime.now().add(const Duration(days: 3))),
          }),
        ),
      );
    },
  ),
  (
    '10-add-server',
    (tester) async {
      final (t, id) = await _addServer(tester);
      final step = _stepEmitter(t, id);
      step('connect', 'done', 'connected to 203.0.113.5:22 as root', 'connect.root', {'address': '203.0.113.5:22'});
      step('root-access', 'skipped', 'logged in as root', 'root_access.not_needed');
      step('os', 'done', 'Debian GNU/Linux 12 (bookworm), amd64', 'os.done', {
        'os': 'Debian GNU/Linux 12 (bookworm)',
        'arch': 'amd64',
      });
      step('existing', 'skipped', 'fresh server', 'existing.fresh');
      step('packages', 'running');
      t.emit('operation.progress', {
        'operation_id': id,
        'log': 'trusting host key SHA256:Qm9vZ3JhcGhpdGVLZXk1234abcd on first use',
      });
      await _settle(tester);
    },
  ),
  (
    '10b-add-server-done',
    (tester) async {
      final (t, id) = await _addServer(tester);
      final step = _stepEmitter(t, id);
      for (final e in _addServerRun) {
        step(e.$1, e.$2, e.$3, e.$4, e.$5);
      }
      // Progress reaches the screen before the outcome (as with the
      // real core, whose events come one by one).
      await tester.pump();
      t.emit('operation.done', {
        'operation_id': id,
        'method': 'server.add',
        'result': {
          'name': 'Амстердам',
          'node_id': 'n-1a2b3c',
          'os': 'Debian GNU/Linux 12 (bookworm)',
          'arch': 'amd64',
          'host_key': 'SHA256:Qm9vZ3JhcGhpdGVLZXk1234abcd',
          'warnings': ['bbr: config written to /etc/sysctl.d/90-kvn.conf but not active (now: cubic pfifo_fast)'],
        },
      });
      await _settle(tester);
    },
  ),
  (
    '10c-add-server-failed',
    (tester) async {
      final (t, id) = await _addServer(tester);
      final step = _stepEmitter(t, id);
      step('connect', 'done', 'connected to 203.0.113.5:22 as admin', 'connect.user', {
        'address': '203.0.113.5:22',
        'user': 'admin',
      });
      step(
        'root-access',
        'failed',
        'provision: user cannot use sudo: sudo did not accept the password of admin',
        'root_access.sudo_password_wrong',
        {'user': 'admin'},
      );
      await tester.pump();
      t.emit('operation.failed', {
        'operation_id': id,
        'method': 'server.add',
        'error': {
          'code': 'no_sudo',
          'message': 'root-access: provision: user cannot use sudo: sudo did not accept the password of admin',
        },
      });
      await _settle(tester);
    },
  ),
  (
    '10d-add-server-steps',
    (tester) async {
      final (t, id) = await _addServer(tester);
      final step = _stepEmitter(t, id);
      for (final e in _addServerRun) {
        step(e.$1, e.$2, e.$3, e.$4, e.$5);
      }
      // Progress reaches the screen before the outcome (as with the
      // real core, whose events come one by one).
      await tester.pump();
      t.emit('operation.done', {
        'operation_id': id,
        'method': 'server.add',
        'result': {
          'name': 'Амстердам',
          'node_id': 'n-1a2b3c',
          'os': 'Debian GNU/Linux 12 (bookworm)',
          'arch': 'amd64',
          'host_key': 'SHA256:Qm9vZ3JhcGhpdGVLZXk1234abcd',
          'warnings': ['bbr: config written to /etc/sysctl.d/90-kvn.conf but not active (now: cubic pfifo_fast)'],
        },
      });
      await _settle(tester);
      // The step list below the outcome.
      await tester.drag(find.byType(SingleChildScrollView).first, const Offset(0, -900));
      await tester.pump(const Duration(milliseconds: 500));
    },
  ),
  ('12-servers', _openServers),
  (
    '12b-server-detail',
    (tester) async {
      await _openServers(tester);
      await tester.tap(find.byKey(const Key('server.Амстердам')));
      await tester.pumpAndSettle();
    },
  ),
  (
    '12c-server-remove',
    (tester) async {
      await _openServers(tester);
      await tester.tap(find.byKey(const Key('server.Франкфурт')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byKey(const Key('server.remove')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('server.remove')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('server.removeCompromised')));
      await tester.pumpAndSettle();
    },
  ),
  (
    '12d-server-upgrade',
    (tester) async {
      final (t, _) = await _pump(tester, _fleet());
      await _push(tester, const ServerUpgradeScreen(servers: ['Амстердам', 'Франкфурт', 'Хельсинки'], all: true));
      final id = t.requestsOf('server.upgrade').single['operation_id'] as String;
      void step(
        String server,
        String step,
        String status, [
        String messageId = '',
        Map<String, String> args = const {},
      ]) => t.emit('operation.progress', {
        'operation_id': id,
        'step': {
          'step': step,
          'title': step,
          'status': status,
          'message': '',
          'server': server,
          if (messageId.isNotEmpty) 'message_id': messageId,
          if (args.isNotEmpty) 'message_args': args,
        },
      });
      step('Амстердам', 'connect', 'done', 'connect.cluster_key', {'address': '203.0.113.5:22'});
      step('Амстердам', 'peers', 'done', 'peers.in_sync', {'count': '2'});
      step('Франкфурт', 'connect', 'done', 'connect.cluster_key', {'address': '198.51.100.7:22'});
      step('Франкфурт', 'os', 'done', 'os.done', {'os': 'Debian GNU/Linux 12 (bookworm)', 'arch': 'amd64'});
      step('Франкфурт', 'existing', 'done', 'existing.found', {'node': 'n-2b3c4d'});
      step('Франкфурт', 'xray', 'skipped', 'xray.installed', {'version': '26.11.9'});
      step('Франкфурт', 'agent', 'done', 'agent.done', {'sha256': '4f2a9c0d1e3b5a7c'});
      step('Франкфурт', 'units', 'done', 'units.unchanged');
      step('Франкфурт', 'start', 'done');
      step('Франкфурт', 'records', 'done', 'records.done', {'sent': '24', 'new': '0'});
      step('Франкфурт', 'self-check', 'done', 'self_check.done', {'agent': '0.1.0', 'xray': '26.11.9', 'port': '443'});
      step('Франкфурт', 'peers', 'running');
      step('Франкфурт', 'peers', 'progress', 'peers.waiting', {'pending': 'Хельсинки'});
      await _settle(tester);
      // The step being waited for and the server still to come.
      await tester.drag(find.byType(SingleChildScrollView).first, const Offset(0, -500));
      await tester.pump(const Duration(milliseconds: 500));
    },
  ),
  (
    '11-settings',
    (tester) async {
      await _pump(tester, _admin());
      await tester.tap(find.text('Настройки'));
      await tester.pumpAndSettle();
    },
  ),
  (
    '11b-settings-recovered',
    (tester) async {
      await _pump(tester, {
        ..._admin(),
        'cluster.state': (_) => {
          ...clusterJson(initialized: true, servers: 2),
          'name': 'Семья',
          'recovery': {
            'old_cluster_id': '1a2b3c4d5e6f7a8b',
            'unrecovered': ['Хельсинки'],
          },
        },
      });
      await tester.tap(find.text('Настройки'));
      await tester.pumpAndSettle();
      await tester.drag(find.byType(ListView).first, const Offset(0, -240));
      await tester.pumpAndSettle();
    },
  ),
  ('11c-admins', (tester) async => _admins(tester)),
  (
    '11e-network-rules',
    (tester) async {
      await _pump(tester, {..._admin(), ..._networkRules().methods()});
      await tester.tap(find.text('Настройки'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byKey(const Key('settings.networkRules')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings.networkRules')));
      await tester.pumpAndSettle();
    },
  ),
  (
    '11f-network-rules-lists',
    (tester) async {
      await _pump(tester, {..._admin(), ..._networkRules().methods()});
      await tester.tap(find.text('Настройки'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byKey(const Key('settings.networkRules')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings.networkRules')));
      await tester.pumpAndSettle();
      // The sites and the list by link.
      final top = tester.getTopLeft(find.byKey(const Key('netrules.preset.ru-blocked-full'))).dy;
      await tester.drag(find.byType(ListView).last, Offset(0, 100 - top));
      await tester.pumpAndSettle();
    },
  ),
  (
    '11d-admin-revoke',
    (tester) async {
      await _admins(tester);
      await tester.tap(find.byKey(const Key('admin.revoke.5c0ffee15bad1dea')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('admin.revokeDiscard')));
      await tester.pumpAndSettle();
    },
  ),
];

/// The welcome screen's recovery, at its explanation.
Future<(FakeTransport, FakePlatform)> _recover(WidgetTester tester) async {
  _recovered = 0;
  final r = await _pump(tester, {
    ..._base(),
    'cluster.state': (_) =>
        _recovered == 0 ? clusterJson() : {...clusterJson(initialized: true, servers: _recovered), 'name': 'Семья'},
    'profile.state': (_) => throw FakeError('not_enrolled', 'no invite accepted'),
    'cluster.recover': (r) => {'operation_id': r['operation_id']},
    'client.list': (_) => {'clients': []},
    'server.list': (_) => {'servers': []},
  });
  await _push(tester, const RecoverScreen());
  return r;
}

/// Servers this home holds after the recovery of the scene.
var _recovered = 0;

/// A recovery of [servers] servers started (their names as addresses, so
/// that the cards read as on a real network); the operation's ID.
Future<(FakeTransport, String)> _recoverRun(WidgetTester tester, {int servers = 2}) async {
  final (t, _) = await _recover(tester);
  await tester.tap(find.byKey(const Key('recover.continue')));
  await tester.pumpAndSettle();
  for (final (i, name) in ['Амстердам', 'Франкфурт'].take(servers).indexed) {
    if (i > 0) {
      await tester.ensureVisible(find.byKey(const Key('recover.add')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('recover.add')));
      await tester.pumpAndSettle();
    }
    await tester.enterText(find.byKey(Key('recover.$i.host')), name);
    await tester.enterText(find.byKey(Key('recover.$i.password')), 'password');
  }
  await tester.ensureVisible(find.byKey(const Key('recover.start')));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('recover.start')));
  await tester.pump();
  await tester.pump();
  final id = t.requestsOf('cluster.recover').single['operation_id'] as String;
  t.emit('operation.started', {'operation_id': id, 'method': 'cluster.recover'});
  return (t, id);
}

Map<String, Object?> _rstep(
  String server,
  String step,
  String status, [
  String messageId = '',
  Map<String, String> args = const {},
]) => {
  'step': step,
  'title': step,
  'status': status,
  'message': '',
  'server': server,
  if (messageId.isNotEmpty) 'message_id': messageId,
  if (args.isNotEmpty) 'message_args': args,
};

void _recoverLogin(FakeTransport t, String id, String server) {
  for (final st in [
    _rstep(server, 'connect', 'done', 'connect.root', {'address': '$server:22'}),
    _rstep(server, 'root-access', 'skipped', 'root_access.not_needed'),
    _rstep(server, 'ssh-key', 'done', 'ssh_key.done'),
  ]) {
    t.emit('operation.progress', {'operation_id': id, 'step': st});
  }
}

/// The admin keys of a cluster whose main administrator is this device:
/// another administrator and a revoked one.
Future<void> _admins(WidgetTester tester) async {
  await _pump(tester, {
    ..._admin(),
    'admin.list': (_) => {
      'admins': [
        {'id': '088fac5a9ab987f7', 'root': true, 'revoked': false, 'self': true},
        {'id': '5c0ffee15bad1dea', 'root': false, 'revoked': false, 'self': false},
        {'id': '0ddba11cafe0babe', 'root': false, 'revoked': true, 'self': false},
      ],
    },
  });
  await tester.tap(find.text('Настройки'));
  await tester.pumpAndSettle();
  await tester.ensureVisible(find.byKey(const Key('settings.admins')));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('settings.admins')));
  await tester.pumpAndSettle();
}

/// Opens the add-server wizard and starts a setup; the operation's ID.
Future<(FakeTransport, String)> _addServer(WidgetTester tester) async {
  final (t, _) = await _pump(tester, _admin());
  await _push(tester, const AddServerScreen());
  await tester.enterText(find.byKey(const Key('server.host')), '203.0.113.5');
  await tester.enterText(find.byKey(const Key('server.password')), 'password');
  await tester.tap(find.byKey(const Key('server.start')));
  await tester.pump();
  await tester.pump();
  final id = t.requestsOf('server.add').single['operation_id'] as String;
  t.emit('operation.started', {'operation_id': id, 'method': 'server.add'});
  return (t, id);
}

/// Emits step events as the core does: English text, message ID, values.
void Function(String, String, [String, String, Map<String, String>]) _stepEmitter(FakeTransport t, String id) =>
    (step, status, [message = '', messageId = '', args = const {}]) => t.emit('operation.progress', {
      'operation_id': id,
      'step': {
        'step': step,
        'title': step,
        'status': status,
        'message': message,
        if (messageId.isNotEmpty) 'message_id': messageId,
        if (args.isNotEmpty) 'message_args': args,
      },
    });

/// A whole server.add run, as the core reports it (a container: BBR stays off).
const _addServerRun = <(String, String, String, String, Map<String, String>)>[
  ('connect', 'done', 'connected to 203.0.113.5:22 as root', 'connect.root', {'address': '203.0.113.5:22'}),
  ('root-access', 'skipped', 'logged in as root', 'root_access.not_needed', {}),
  (
    'os',
    'done',
    'Debian GNU/Linux 12 (bookworm), amd64',
    'os.done',
    {'os': 'Debian GNU/Linux 12 (bookworm)', 'arch': 'amd64'},
  ),
  ('existing', 'skipped', 'fresh server', 'existing.fresh', {}),
  ('packages', 'done', 'system upgraded, packages installed', 'packages.done', {}),
  ('auto-upgrades', 'done', '', '', {}),
  (
    'bbr',
    'warning',
    'config written to /etc/sysctl.d/90-kvn.conf but not active (now: cubic pfifo_fast); this is expected in containers',
    'bbr.inactive',
    {'file': '/etc/sysctl.d/90-kvn.conf', 'now': 'cubic pfifo_fast'},
  ),
  ('ssh-key', 'done', 'key login verified', 'ssh_key.done', {}),
  ('ssh-harden', 'done', 'password login disabled, key login verified', 'ssh_harden.done', {}),
  ('firewall', 'done', 'allowing tcp 22,443', 'firewall.done', {'ports': '22,443'}),
  ('fail2ban', 'done', 'sshd jail active', 'fail2ban.done', {}),
  (
    'xray',
    'done',
    'uploaded 15.2 MB, sha256 verified on the node; Xray 26.11.9',
    'xray.done',
    {'bytes': '15200000', 'version': 'Xray 26.11.9'},
  ),
  ('agent', 'done', 'sha256 4f2a9c0d1e3b5a7c…', 'agent.done', {'sha256': '4f2a9c0d1e3b5a7c'}),
  ('units', 'done', '', '', {}),
  ('init', 'done', 'node n-1a2b3c', 'init.done', {'node': 'n-1a2b3c'}),
  ('start', 'done', '', '', {}),
  ('records', 'done', '3 sent, 3 new', 'records.done', {'sent': '3', 'new': '3'}),
  (
    'self-check',
    'done',
    'agent 0.1.0, xray 26.11.9, port 443 listening',
    'self_check.done',
    {'agent': '0.1.0', 'xray': '26.11.9', 'port': '443'},
  ),
];

Future<void> _settle(WidgetTester tester) async {
  await tester.pump(const Duration(milliseconds: 500));
  await tester.pump(const Duration(milliseconds: 500));
  // Unfocus the text fields of the form that was there before.
  FocusManager.instance.primaryFocus?.unfocus();
  await tester.pump(const Duration(milliseconds: 500));
}

Future<void> _capture(WidgetTester tester, String path) async {
  final boundary = tester.renderObject<RenderRepaintBoundary>(find.byKey(_boundary));
  await tester.runAsync(() async {
    final image = await boundary.toImage(pixelRatio: _ratio);
    final png = await image.toByteData(format: ui.ImageByteFormat.png);
    image.dispose();
    File(path)
      ..createSync(recursive: true)
      ..writeAsBytesSync(png!.buffer.asUint8List());
  });
}

/// All screens in one picture: a title, the light row and the dark row,
/// each screen at half the resolution of its file.
Future<void> _sheet(WidgetTester tester) async {
  await tester.runAsync(() async {
    const scale = 0.5;
    const gap = 24.0;
    const header = 72.0;
    const label = 40.0;
    final w = _size.width * _ratio * scale;
    final h = _size.height * _ratio * scale;
    final n = _screens.length;
    final width = gap + n * (w + gap);
    final height = header + 2 * (label + h + gap);
    final recorder = ui.PictureRecorder();
    final canvas = Canvas(recorder);
    canvas.drawRect(Rect.fromLTWH(0, 0, width, height), Paint()..color = const Color(0xFF8A8D91));
    void text(String s, Offset at, double size, {FontWeight weight = FontWeight.w500}) {
      final b = ui.ParagraphBuilder(ui.ParagraphStyle(fontFamily: 'Roboto', fontSize: size, fontWeight: weight))
        ..pushStyle(ui.TextStyle(color: const Color(0xFFFFFFFF)))
        ..addText(s);
      final p = b.build()..layout(const ui.ParagraphConstraints(width: 2000));
      canvas.drawParagraph(p, at);
    }

    text('kvn', const Offset(gap, 18), 30, weight: FontWeight.w700);
    for (final (row, mode) in [(0, 'light'), (1, 'dark')]) {
      final top = header + row * (label + h + gap);
      text(mode, Offset(gap, top + 6), 20);
      for (var i = 0; i < n; i++) {
        final name = _screens[i].$1;
        final file = File('$_out/$mode/$name.png');
        final codec = await ui.instantiateImageCodec(file.readAsBytesSync());
        final image = (await codec.getNextFrame()).image;
        final dst = Rect.fromLTWH(gap + i * (w + gap), top + label, w, h);
        canvas.drawImageRect(
          image,
          Rect.fromLTWH(0, 0, image.width.toDouble(), image.height.toDouble()),
          dst,
          Paint()..filterQuality = FilterQuality.medium,
        );
        image.dispose();
        if (row == 0) text(name, Offset(dst.left + 150, top + 8), 16, weight: FontWeight.w400);
      }
    }
    final picture = recorder.endRecording();
    final image = await picture.toImage(width.ceil(), height.ceil());
    final png = await image.toByteData(format: ui.ImageByteFormat.png);
    image.dispose();
    File('$_out/sheet.png').writeAsBytesSync(png!.buffer.asUint8List());
  });
}

/// macOS in a desktop window (logical size, pixel ratio 1): the system VPN
/// with split tunnelling (step M5.5), not in the sheet.
const _desktopSize = Size(1280, 800);

FakePlatform _mac() => FakePlatform(systemVpn: true, platformName: 'macos')
  ..vpnStateResponse =
      '{"result":{"state":"running","mode":"tun","stats":{"uplink":48200000,"downlink":912000000,'
      '"direct_uplink":3100000,"direct_downlink":120000000}}}';

final _desktop = <(String, Future<void> Function(WidgetTester))>[
  (
    'mac-04g-connection-split',
    (tester) async => _pump(tester, {..._client(), ..._routingLists().methods()}, platform: _mac()),
  ),
  (
    'mac-04j-routing-presets',
    (tester) async {
      await _pump(tester, {..._client(), ..._routingLists().methods()}, platform: _mac());
      await tester.ensureVisible(find.byKey(const Key('connection.routing')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('connection.routing')));
      await tester.pumpAndSettle();
      // The ready-made lists, the full list's note about the Mac.
      final top = tester.getTopLeft(find.byKey(const Key('routing.preset.ru-direct'))).dy;
      await tester.drag(find.byType(ListView).last, Offset(0, 140 - top));
      await tester.pumpAndSettle();
    },
  ),
];

void main() {
  setUpAll(_loadFonts);

  for (final b in Brightness.values) {
    final mode = b == Brightness.light ? 'light' : 'dark';
    for (final (name, open) in _desktop) {
      testWidgets('$mode $name', (tester) async {
        tester.view.physicalSize = _desktopSize;
        tester.view.devicePixelRatio = 1;
        tester.platformDispatcher.platformBrightnessTestValue = b;
        addTearDown(tester.view.reset);
        addTearDown(tester.platformDispatcher.clearPlatformBrightnessTestValue);
        await open(tester);
        await _capture(tester, '$_out/$mode/$name.png');
        await tester.pumpWidget(const SizedBox.shrink());
      }, skip: _out.isEmpty);
    }
  }

  for (final b in Brightness.values) {
    final mode = b == Brightness.light ? 'light' : 'dark';
    for (final (name, open) in _screens) {
      testWidgets('$mode $name', (tester) async {
        tester.view.physicalSize = _size * _ratio;
        tester.view.devicePixelRatio = _ratio;
        tester.platformDispatcher.platformBrightnessTestValue = b;
        addTearDown(tester.view.reset);
        addTearDown(tester.platformDispatcher.clearPlatformBrightnessTestValue);
        await open(tester);
        await _capture(tester, '$_out/$mode/$name.png');
        // Drop the app so that the next screen starts afresh.
        await tester.pumpWidget(const SizedBox.shrink());
      }, skip: _out.isEmpty);
    }
  }
  testWidgets('sheet', _sheet, skip: _out.isEmpty);
}
