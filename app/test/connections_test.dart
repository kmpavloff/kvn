// Issue #17: several connections. The list with statuses (the one in use
// marked, the others as of their last check, checked when the list
// opens), switching (a question only while the VPN is on; the VPN
// reconnects through the chosen network), adding by invitation (nothing
// replaced), removing (with a question; the one in use turns the VPN
// off), a damaged entry, an app with one connection as the storage
// migration leaves it; renaming the network in Settings.
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

class _World {
  _World(List<Map<String, Object?>> states) : acc = FakeAccesses(states: states) {
    acc.vpnOn = () => vpn != 'stopped';
  }

  final FakeAccesses acc;
  String vpn = 'stopped';
  Map<String, Object?> cluster = clusterJson();
  late FakeTransport t;

  Map<String, FakeMethod> methods() => {
    ...acc.methods(),
    'vpn.state': (_) => {'state': vpn},
    'vpn.start': (_) {
      vpn = 'running';
      return {'state': vpn, 'mode': 'proxy', 'source': 'enrolled'};
    },
    'vpn.stop': (_) {
      vpn = 'stopped';
      return {'state': vpn};
    },
    'vpn.servers': (_) => {'servers': [], 'pinned': ''},
    'core.version': (_) => {'version': '0.1.0-dev', 'xray_core': '26.11.9', 'xray_node': '26.11.9', 'api': 1},
    'cluster.state': (_) => cluster,
    'cluster.rename': (r) {
      final name = r['name'] as String;
      cluster = {...cluster, 'name': name};
      return cluster;
    },
    'client.list': (_) => {'clients': []},
    'server.list': (_) => {'servers': []},
    'server.status': (_) => {'servers': []},
    'profile.inspect': (r) => {
      'cluster_id': 'c9',
      'device_id': 'd-9',
      'expires_at': DateTime.now().add(const Duration(days: 3)).toUtc().toIso8601String(),
      'expired': false,
      'nodes': [
        {'address': '198.51.100.7', 'port': 443, 'sni': 'www.samsung.com'},
      ],
    },
  };
}

Future<(_World, AppController)> _start(WidgetTester tester, _World w) async {
  w.t = FakeTransport(w.methods());
  w.acc.t = w.t;
  final c = AppController(core: KvnCore(w.t), platform: FakePlatform());
  await c.start();
  c.localeValue.value = const Locale('en');
  await tester.pumpWidget(KvnApp(controller: c));
  await tester.pumpAndSettle();
  return (w, c);
}

Future<void> _tapKey(WidgetTester tester, String key) async {
  final f = find.byKey(Key(key));
  await tester.ensureVisible(f);
  await tester.pump();
  await tester.tap(f);
  await tester.pumpAndSettle();
}

Future<void> _openList(WidgetTester tester) async {
  await tester.tap(find.byTooltip('Settings'));
  await tester.pumpAndSettle();
  await _tapKey(tester, 'settings.connections');
}

void main() {
  testWidgets('one connection, as the storage migration leaves it: shown, in use, the list reachable', (tester) async {
    final w = _World([profileJson()]);
    final (_, c) = await _start(tester, w);
    expect(c.accesses, hasLength(1));
    expect(find.text('Through “Family”'), findsOneWidget);
    expect(find.text('Access is on'), findsOneWidget);
    // One connection: the row opens the list, not a sheet.
    await _tapKey(tester, 'connection.network');
    expect(find.text('Connections'), findsOneWidget);
    expect(find.byKey(Key('connections.item.${w.acc.ids.single}')), findsOneWidget);
    expect(find.byKey(const Key('connections.inUse')), findsOneWidget);
    expect(find.text('Works'), findsOneWidget);
    // Nothing else to check: the one in use is not refreshed here.
    expect(w.t.requestsOf('profile.refresh'), isEmpty);
  });

  testWidgets('two connections: switch in two taps from the main screen; the other checked when the list opens', (
    tester,
  ) async {
    final w = _World([profileJson(), otherProfile('c2', 'USA')]);
    final (_, c) = await _start(tester, w);
    expect(find.text('Family'), findsWidgets);
    await _tapKey(tester, 'connection.network');
    expect(find.text('Connect through'), findsOneWidget);
    await _tapKey(tester, 'sheet.access.${w.acc.ids[1]}');
    // VPN off: no question.
    expect(find.byType(AlertDialog), findsNothing);
    expect(w.t.requestsOf('profile.use').single, {'id': w.acc.ids[1]});
    expect(c.profile!.clusterName, 'USA');
    expect(find.text('Through “USA”'), findsOneWidget);
    expect(find.text('Now connecting through “USA”'), findsOneWidget);

    // The list: the one not in use is checked (an inactive refresh), its
    // time shown; the screen of the one in use does not change.
    await _openList(tester);
    expect(w.t.requestsOf('profile.refresh'), [
      {'id': w.acc.ids[0]},
    ]);
    expect(find.textContaining('as of'), findsOneWidget);
    expect(c.profile!.clusterName, 'USA');
  });

  testWidgets('switching while the VPN is on: asked, then off, switched, on again', (tester) async {
    final w = _World([profileJson(), otherProfile('c2', 'USA')])..vpn = 'running';
    final (_, c) = await _start(tester, w);
    await _openList(tester);
    await tester.tap(find.byKey(Key('connections.item.${w.acc.ids[1]}')));
    await tester.pumpAndSettle();
    expect(find.text('Switch to “USA”?'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('profile.use'), isEmpty);
    await tester.tap(find.byKey(Key('connections.item.${w.acc.ids[1]}')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Switch'));
    await tester.pumpAndSettle();
    final order = [
      for (final call in w.t.calls)
        if (call.$1 == 'vpn.stop' || call.$1 == 'profile.use' || call.$1 == 'vpn.start') call.$1,
    ];
    expect(order, ['vpn.stop', 'profile.use', 'vpn.start']);
    expect(c.vpn.state, 'running');
    expect(c.profile!.clusterName, 'USA');
  });

  testWidgets('add by invitation from the list: added next to the others', (tester) async {
    final w = _World([profileJson()]);
    w.acc.acceptState = (_) => otherProfile('c9', 'USA');
    final (_, c) = await _start(tester, w);
    await _openList(tester);
    await _tapKey(tester, 'connections.add');
    await tester.enterText(find.byKey(const Key('invite.link')), testInvite);
    await _tapKey(tester, 'invite.continue');
    expect(find.byKey(const Key('invite.adds')), findsOneWidget);
    expect(find.textContaining('they stay'), findsOneWidget);
    await _tapKey(tester, 'invite.accept');
    expect(find.byType(AlertDialog), findsNothing);
    expect(w.t.requestsOf('profile.accept').single, {'link': testInvite});
    expect(c.accesses, hasLength(2));
    expect(c.accesses.where((a) => a.active).single.state!.clusterName, 'USA');
    expect(find.text('Through “USA”'), findsOneWidget);
  });

  testWidgets('an invitation of a stored network says it renews that connection', (tester) async {
    final w = _World([profileJson()]);
    final (world, _) = await _start(tester, w);
    world.t.methods['profile.inspect'] = (r) => {
      'cluster_id': 'c1',
      'device_id': 'd-1',
      'expires_at': DateTime.now().add(const Duration(days: 3)).toUtc().toIso8601String(),
      'expired': false,
      'nodes': [],
      'access_id': world.acc.ids.single,
    };
    await tester.tap(find.byKey(const Key('connection.invite')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('invite.link')), testInvite);
    await _tapKey(tester, 'invite.continue');
    expect(find.byKey(const Key('invite.renews')), findsOneWidget);
    expect(find.text('This invitation renews the connection through “Family”.'), findsOneWidget);
  });

  testWidgets('remove: asked; the one in use turns the VPN off and it stays off; the last one leaves the app', (
    tester,
  ) async {
    final w = _World([profileJson(), otherProfile('c2', 'USA')])..vpn = 'running';
    final (_, c) = await _start(tester, w);
    await _openList(tester);
    // The one not in use: asked, removed, the VPN untouched.
    await tester.tap(find.byKey(Key('connections.menu.${w.acc.ids[1]}')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Remove from this device'));
    await tester.pumpAndSettle();
    expect(find.text('Remove “USA”?'), findsOneWidget);
    expect(find.textContaining('stays listed until its administrator removes it'), findsOneWidget);
    expect(find.textContaining('The VPN is on through this connection'), findsNothing);
    await tester.tap(find.text('Remove'));
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('profile.remove').single, {'id': 'a-000000000002'});
    expect(w.t.requestsOf('vpn.stop'), isEmpty);
    expect(c.accesses, hasLength(1));
    // The one in use, with the VPN on: said; the VPN goes off and stays.
    final id = w.acc.ids.single;
    await tester.tap(find.byKey(Key('connections.menu.$id')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Remove from this device'));
    await tester.pumpAndSettle();
    expect(find.textContaining('The VPN is on through this connection'), findsOneWidget);
    await tester.tap(find.text('Remove'));
    await tester.pumpAndSettle();
    final order = [
      for (final call in w.t.calls)
        if (call.$1 == 'vpn.stop' || call.$1 == 'profile.remove' || call.$1 == 'vpn.start') call.$1,
    ];
    expect(order, ['profile.remove', 'vpn.stop', 'profile.remove']);
    expect(c.vpn.state, 'stopped');
    expect(c.accesses, isEmpty);
    expect(c.profile, isNull);
    expect(c.isClient, isFalse);
  });

  testWidgets('a damaged connection is said and not checked', (tester) async {
    final w = _World([profileJson()]);
    final (world, c) = await _start(tester, w);
    world.t.methods['profile.list'] = (_) => {
      'accesses': [
        {'id': world.acc.ids.single, 'active': true, 'added_at': '2026-12-18T10:00:00Z', 'state': profileJson()},
        {
          'id': 'a-00000000000f',
          'active': false,
          'added_at': '2026-12-18T10:00:00Z',
          'error': {'code': 'storage_corrupt', 'message': 'state.json'},
        },
      ],
      'active': world.acc.ids.single,
    };
    await c.reloadAccesses();
    await _openList(tester);
    expect(find.text('Damaged connection'), findsOneWidget);
    expect(find.textContaining('Its data on this device is damaged'), findsOneWidget);
    // The damaged one is not refreshed.
    expect(world.t.requestsOf('profile.refresh'), isEmpty);
  });

  testWidgets('rename the network in Settings: checked, sent, shown', (tester) async {
    final w = _World([]);
    w.cluster = {...clusterJson(initialized: true, servers: 1), 'ssh': true, 'clients': 1};
    final (_, c) = await _start(tester, w);
    await tester.tap(find.text('Settings'));
    await tester.pumpAndSettle();
    await _tapKey(tester, 'settings.rename');
    await tester.enterText(find.byKey(const Key('rename.name')), '   ');
    await _tapKey(tester, 'rename.ok');
    expect(find.text('The name is empty or too long.'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('rename.name')), 'Дача у моря и леса, длинное имя');
    await _tapKey(tester, 'rename.ok');
    expect(find.text('The name is empty or too long.'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('rename.name')), 'Дача');
    await _tapKey(tester, 'rename.ok');
    expect(w.t.requestsOf('cluster.rename').single, {'name': 'Дача'});
    expect(c.cluster!.name, 'Дача');
    expect(find.text('The network is now “Дача”'), findsOneWidget);
  });
}
