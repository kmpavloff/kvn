// Server choice and failover on the connection screen (docs/M3.md, 6.5):
// the server row, the choice sheet with its checks, the quiet line after
// an automatic switch, the no-link panel per mode, a single-server
// profile, and the macOS path (the engine in the extension).
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

const _ams = 'vless:n1';
const _fra = 'vless:n2';
const _hel = 'vless:n3';

Map<String, Object?> _profile({int nodes = 3}) => {
  ...profileJson(),
  'nodes': [
    {'id': 'n1', 'name': 'ams', 'address': '203.0.113.1'},
    {'id': 'n2', 'name': 'fra', 'address': '203.0.113.2'},
    {'id': 'n3', 'name': 'hel', 'address': '203.0.113.3'},
  ].take(nodes).toList(),
};

Map<String, Object?> _servers({String pinned = '', bool checked = false, String current = '', int nodes = 3}) => {
  'pinned': pinned,
  'servers': [
    {
      'id': _ams,
      'name': 'ams',
      'state': checked ? 'up' : 'unknown',
      'latency_ms': checked ? 45 : 0,
      'current': current == _ams,
    },
    {'id': _fra, 'name': 'fra', 'state': checked ? 'down' : 'unknown', 'current': current == _fra},
    {'id': _hel, 'name': 'hel', 'state': 'unknown', 'current': current == _hel},
  ].take(nodes).toList(),
};

Map<String, Object?> _running({String id = _ams, String name = 'ams', bool pinned = false, String link = 'up'}) => {
  'state': 'running',
  'mode': 'tun',
  'link': link,
  'server': {
    'id': id,
    'name': name,
    'pinned': pinned,
    'reason': 'start',
    'since': DateTime.now().toUtc().toIso8601String(),
  },
  'stats': {'uplink': 0, 'downlink': 0},
};

/// Starts the app in English over fake core methods for an enrolled
/// client; [vpn] is what vpn.state answers.
Future<(FakeTransport, FakePlatform, AppController)> _pump(
  WidgetTester tester, {
  Map<String, Object?>? vpn,
  String pinned = '',
  int nodes = 3,
  FakePlatform? platform,
  Map<String, FakeMethod> extra = const {},
}) async {
  var pin = pinned;
  final t = FakeTransport({
    'cluster.state': (_) => clusterJson(),
    'profile.state': (_) => _profile(nodes: nodes),
    'vpn.state': (_) => vpn ?? {'state': 'stopped'},
    'vpn.check': (_) => vpn ?? {'state': 'stopped'},
    'vpn.monitor': (_) => vpn ?? {'state': 'stopped'},
    'vpn.servers': (r) => _servers(
      pinned: pin,
      checked: r['probe'] == true,
      current: vpn == null ? '' : ((vpn['server'] as Map)['id'] as String),
      nodes: nodes,
    ),
    'vpn.select': (r) {
      pin = r['server'] as String;
      return vpn ?? {'state': 'stopped'};
    },
    ...extra,
  });
  final p = platform ?? FakePlatform(systemVpn: true);
  final c = AppController(core: KvnCore(t), platform: p);
  await c.start();
  c.localeValue.value = const Locale('en');
  await tester.pumpWidget(KvnApp(controller: c));
  await tester.pumpAndSettle();
  return (t, p, c);
}

String _rowText(WidgetTester tester) {
  final texts = tester.widgetList<Text>(
    find.descendant(of: find.byKey(const Key('connection.server')), matching: find.byType(Text)),
  );
  return texts.map((t) => t.data).join();
}

Future<void> _openSheet(WidgetTester tester) async {
  await tester.ensureVisible(find.byKey(const Key('connection.server')));
  await tester.pump();
  await tester.tap(find.byKey(const Key('connection.server')));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('the server row: automatic while off, with the current server while on, the pinned name', (tester) async {
    final (t, _, c) = await _pump(tester);
    expect(_rowText(tester), 'Server: Automatic');
    expect(t.requestsOf('vpn.servers').first['probe'], false);
    expect(find.byIcon(Icons.chevron_right), findsOneWidget);
    t.emit('vpn.state', {'state': 'running'});
    t.emit('vpn.server', {'id': _fra, 'name': 'fra', 'pinned': false, 'reason': 'start'});
    await tester.pumpAndSettle();
    expect(_rowText(tester), 'Server: Automatic · fra');
    expect(c.servers.servers.firstWhere((s) => s.id == _fra).current, isTrue);
    // Stopping forgets the server the engine ran.
    t.emit('vpn.state', {'state': 'stopped'});
    await tester.pumpAndSettle();
    expect(c.vpn.server, isNull);
    expect(_rowText(tester), 'Server: Automatic');
  });

  testWidgets('the row of a pinned server names it', (tester) async {
    await _pump(tester, pinned: _hel);
    expect(_rowText(tester), 'Server: hel');
  });

  testWidgets('the sheet checks the servers and shows states, latency and the current one', (tester) async {
    final (t, _, _) = await _pump(tester, vpn: _running());
    await _openSheet(tester);
    expect(find.text('Choose a server'), findsOneWidget);
    expect(find.textContaining('move to another one if it stops answering'), findsOneWidget);
    expect(t.requestsOf('vpn.servers').last['probe'], true);
    expect(find.byKey(const Key('servers.dot.$_ams.up')), findsOneWidget);
    expect(find.byKey(const Key('servers.dot.$_fra.down')), findsOneWidget);
    expect(find.byKey(const Key('servers.dot.$_hel.unknown')), findsOneWidget);
    expect(find.text('now · 45 ms'), findsOneWidget);
    expect(find.text('not answering'), findsOneWidget);
    expect(find.text('not checked'), findsOneWidget);
    expect(find.byKey(const Key('servers.checking')), findsNothing);
    // Automatic is selected.
    expect(
      find.descendant(of: find.byKey(const Key('servers.auto')), matching: find.byIcon(Icons.check)),
      findsOneWidget,
    );
    // Picking a server pins it and closes the sheet.
    await tester.tap(find.byKey(const Key('servers.item.$_hel')));
    await tester.pumpAndSettle();
    expect(t.requestsOf('vpn.select').single['server'], _hel);
    expect(find.text('Choose a server'), findsNothing);
    expect(_rowText(tester), 'Server: hel');
    // And automatic again.
    await _openSheet(tester);
    expect(
      find.descendant(of: find.byKey(const Key('servers.item.$_hel')), matching: find.byIcon(Icons.check)),
      findsOneWidget,
    );
    await tester.tap(find.byKey(const Key('servers.auto')));
    await tester.pumpAndSettle();
    expect(t.requestsOf('vpn.select').last['server'], '');
  });

  testWidgets('after an automatic switch a quiet line stays for a minute', (tester) async {
    final (t, _, _) = await _pump(tester, vpn: _running());
    expect(find.byKey(const Key('connection.failover')), findsNothing);
    t.emit('vpn.server', {
      'id': _fra,
      'name': 'fra',
      'pinned': false,
      'reason': 'failover',
      'from_id': _ams,
      'from_name': 'ams',
    });
    await tester.pump();
    await tester.pump();
    expect(find.text('ams is not answering — switched to fra'), findsOneWidget);
    expect(_rowText(tester), 'Server: Automatic · fra');
    await tester.pump(const Duration(seconds: 30));
    expect(find.byKey(const Key('connection.failover')), findsOneWidget);
    await tester.pump(const Duration(seconds: 31));
    expect(find.byKey(const Key('connection.failover')), findsNothing);
  });

  testWidgets('no link: automatic tries other servers; pinned offers automatic', (tester) async {
    final (t, _, _) = await _pump(tester, vpn: _running(link: 'down'));
    expect(find.byKey(const Key('connection.nolink')), findsOneWidget);
    expect(find.textContaining('Trying other servers.'), findsOneWidget);
    expect(find.byKey(const Key('connection.auto')), findsNothing);
    t.emit('vpn.server', {'id': _ams, 'name': 'ams', 'pinned': true, 'reason': 'user'});
    await tester.pumpAndSettle();
    expect(find.textContaining('Trying other servers.'), findsNothing);
    expect(find.textContaining('chosen by hand'), findsOneWidget);
    await tester.ensureVisible(find.byKey(const Key('connection.auto')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('connection.auto')));
    await tester.pumpAndSettle();
    expect(t.requestsOf('vpn.select').single['server'], '');
  });

  testWidgets('one server: the row is plain text, no choice, no other servers to try', (tester) async {
    final (t, _, _) = await _pump(tester, nodes: 1, vpn: _running(link: 'down'));
    expect(_rowText(tester), 'Server: ams');
    expect(find.byIcon(Icons.chevron_right), findsNothing);
    await tester.ensureVisible(find.byKey(const Key('connection.server')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('connection.server')));
    await tester.pumpAndSettle();
    expect(find.text('Choose a server'), findsNothing);
    expect(t.requestsOf('vpn.servers').where((r) => r['probe'] == true), isEmpty);
    expect(find.textContaining('Trying other servers.'), findsNothing);
    expect(find.byKey(const Key('connection.auto')), findsNothing);
  });

  testWidgets('macOS: the extension is told the choice and reports the current server', (tester) async {
    final platform = FakePlatform(systemVpn: true)
      ..vpnStateResponse =
          '{"result":{"state":"running","mode":"tun","server":{"id":"$_fra","name":"fra","pinned":false,"reason":"start"}}}';
    platform.onVpnSelect = (s) =>
        '{"result":{"state":"running","mode":"tun","server":{"id":"$s","name":"hel","pinned":true,"reason":"user"}}}';
    // The app's core does not run the VPN: its vpn.state says stopped.
    final (t, p, c) = await _pump(tester, platform: platform);
    expect(_rowText(tester), 'Server: Automatic · fra');
    await _openSheet(tester);
    // "now" comes from the extension, not from the app's core.
    expect(find.text('now · not answering'), findsOneWidget);
    await tester.tap(find.byKey(const Key('servers.item.$_hel')));
    await tester.pumpAndSettle();
    expect(t.requestsOf('vpn.select').single['server'], _hel);
    expect(p.vpnSelects, [_hel]);
    expect(c.vpn.server?.id, _hel);
    expect(_rowText(tester), 'Server: hel');
    // Status pushes carry the server too.
    p.status({
      'state': 'running',
      'mode': 'tun',
      'server': {
        'id': _ams,
        'name': 'ams',
        'pinned': false,
        'reason': 'failover',
        'from_id': _fra,
        'from_name': 'fra',
        'since': DateTime.now().toUtc().toIso8601String(),
      },
    });
    await tester.pump();
    expect(find.text('fra is not answering — switched to ams'), findsOneWidget);
    expect(c.servers.servers.firstWhere((s) => s.id == _ams).current, isTrue);
  });
}
