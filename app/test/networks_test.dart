// Issue #17, part 3: one device manages several networks. The admin tabs
// show the active one with a switch in the title; creating another from
// there makes it active, and its unfinished setup replaces the admin
// tabs (issue #16 per network) with a way back; leaving one keeps the
// other; what the core says about an inactive network (a note of another
// admin's change, a refused admin key) stays off the active one's
// screens; one list of every network with its roles (connection, main
// device, helper, a join waiting), linked by cluster ID.
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:kvn_app/ui/settings.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

/// A managed network of the fake core.
class _Net {
  _Net(
    this.id,
    this.clusterId,
    this.name, {
    this.role = 'main',
    this.servers = 1,
    List<String>? clients,
    this.state = 'ready',
  }) : clients = clients ?? [];

  final String id;
  final String clusterId;
  final String name;
  final String role;
  int servers;
  final List<String> clients;
  final String state;

  bool get unfinished => state == 'ready' && role == 'main' && servers == 0 && clients.isEmpty;

  Map<String, Object?> entry(bool active) => {
    'id': id,
    'active': active,
    'added_at': '2026-12-18T10:00:00Z',
    'state': state,
    'cluster_id': clusterId,
    'name': name,
    if (state == 'ready') 'role': role,
    'servers': servers,
    'clients': clients.length,
    'devices': 0,
    'ssh': role != 'helper',
    if (unfinished) 'setup_unfinished': true,
    if (state == 'joining')
      'join': {'cluster_id': clusterId, 'cluster_name': name, 'request': 'kvn://r/x', 'fingerprint': 'a1b2'},
  };

  Map<String, Object?> clusterState() => state == 'ready'
      ? {
          'initialized': true,
          'name': name,
          'id': clusterId,
          'admin_key': role == 'main' ? clusterId : 'k$clusterId',
          'root': role == 'main',
          'ssh': role != 'helper',
          'servers': servers,
          'clients': clients.length,
          'devices': 0,
        }
      : {
          'initialized': false,
          if (state == 'joining')
            'join': {'cluster_id': clusterId, 'cluster_name': name, 'request': 'kvn://r/x', 'fingerprint': 'a1b2'},
        };
}

class _World {
  _World(this.nets, {List<Map<String, Object?>>? accesses}) : acc = FakeAccesses(states: accesses) {
    active = nets.isEmpty ? '' : nets.first.id;
  }

  final List<_Net> nets;
  final FakeAccesses acc;
  String active = '';
  late FakeTransport t;

  /// The next cluster.use answers this code (then clears).
  String? useFails;

  _Net get cur => nets.firstWhere((n) => n.id == active);

  FakeTagged tagged(Object? r) => FakeTagged(r, active, nets.where((n) => n.id == active).firstOrNull?.clusterId ?? '');

  Map<String, Object?> list() => {
    'networks': [for (final n in nets) n.entry(n.id == active)],
    'active': active,
  };

  void changed() => t.emit('cluster.list_changed', {'active': active, 'ids': nets.map((n) => n.id).toList()});

  Map<String, FakeMethod> methods() => {
    ...acc.methods(),
    'vpn.state': (_) => {'state': 'stopped'},
    'vpn.servers': (_) => {'servers': [], 'pinned': ''},
    'core.version': (_) => {'version': '0.1.0-dev', 'xray_core': '26.11.9', 'xray_node': '26.11.9', 'api': 1},
    'cluster.list': (_) => list(),
    'cluster.use': (r) {
      if (useFails != null) {
        final c = useFails!;
        useFails = null;
        throw FakeError(c, 'an operation on a network is running');
      }
      final id = r['id'] as String;
      if (!nets.any((n) => n.id == id)) throw FakeError('not_found', 'no such network');
      if (id != active) {
        active = id;
        changed();
      }
      return list();
    },
    'cluster.state': (_) => tagged(nets.isEmpty ? {'initialized': false} : cur.clusterState()),
    'cluster.create': (r) {
      final n = _Net('n-${nets.length + 1}00000000000', 'c${nets.length + 1}', r['name'] as String, servers: 0);
      nets.add(n);
      active = n.id;
      changed();
      return tagged(n.clusterState());
    },
    'admin.leave': (r) {
      final n = cur;
      if (n.role == 'main' && r['force'] != true) throw FakeError('bad_request', 'force it', n.id);
      nets.remove(n);
      active = nets.isEmpty ? '' : nets.first.id;
      changed();
      return FakeTagged({'aside': 'admins/${n.id}.previous-20261218T100000Z'}, n.id);
    },
    'client.list': (_) => tagged({
      'clients': [
        for (final (i, name) in cur.clients.indexed) {'id': 'c-$i', 'name': name, 'status': 'active', 'devices': 0},
      ],
    }),
    'server.list': (_) => tagged({
      'servers': [
        for (var i = 0; i < cur.servers; i++)
          {
            'name': '${cur.name}-vps$i',
            'node_id': 'n$i',
            'status': 'active',
            'address': '203.0.113.$i',
            'managed': true,
          },
      ],
    }),
    'server.status': (_) => tagged({'servers': []}),
    'admin.list': (_) => tagged({'admins': []}),
    'admin.pairings': (_) => tagged({'pairings': []}),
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

_Net _fam() => _Net('n-fam000000000', 'c-fam', 'Family', clients: ['alice']);
_Net _dacha() => _Net('n-dacha0000000', 'c-dacha', 'Dacha', role: 'helper', clients: ['bob']);

void main() {
  testWidgets('two managed networks: the tabs show the active one; switched from the title', (tester) async {
    final (w, c) = await _start(tester, _World([_fam(), _dacha()]));
    expect(c.networks, hasLength(2));
    expect(find.text('Network “Family”'), findsOneWidget);
    expect(find.byKey(const Key('client.alice')), findsOneWidget);

    await _tapKey(tester, 'network.switch');
    expect(find.text('Which network to manage'), findsOneWidget);
    expect(find.byKey(const Key('sheet.network.n-dacha0000000')), findsOneWidget);
    expect(find.text('Helper'), findsOneWidget);
    await _tapKey(tester, 'sheet.network.n-dacha0000000');
    expect(w.t.requestsOf('cluster.use').single, {'id': 'n-dacha0000000'});
    expect(c.activeNetwork, 'n-dacha0000000');
    expect(find.text('Network “Dacha”'), findsOneWidget);
    // The people tab was made anew for the other network.
    expect(find.byKey(const Key('client.bob')), findsOneWidget);
    expect(find.byKey(const Key('client.alice')), findsNothing);
    expect(find.text('Now managing “Dacha”'), findsOneWidget);

    // While an operation runs on a network the core keeps the active one.
    w.useFails = 'busy';
    await _tapKey(tester, 'network.switch');
    await _tapKey(tester, 'sheet.network.n-fam000000000');
    expect(c.activeNetwork, 'n-dacha0000000');
    expect(find.text('Network “Dacha”'), findsOneWidget);
  });

  testWidgets('create another network from the switcher: active, unfinished, then back', (tester) async {
    final (w, c) = await _start(tester, _World([_fam()]));
    await _tapKey(tester, 'network.switch');
    await _tapKey(tester, 'sheet.createNetwork');
    await tester.enterText(find.byType(TextField).first, 'Dacha');
    await tester.tap(find.byType(FilledButton).last);
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('cluster.create').single, {'name': 'Dacha'});
    expect(c.networks, hasLength(2));
    expect(c.setupUnfinished, isTrue);
    // The server form, naming the new network.
    expect(find.text('Network “Dacha”'), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();
    // No people or servers tabs for the unfinished network; the way to
    // continue and back to the other network.
    expect(find.byKey(const Key('network.pending')), findsOneWidget);
    expect(find.text('“Dacha” is not set up yet'), findsOneWidget);
    expect(find.byKey(const Key('network.continue')), findsOneWidget);
    expect(find.text('Servers'), findsNothing);
    await _tapKey(tester, 'network.others');
    await _tapKey(tester, 'sheet.network.n-fam000000000');
    expect(find.byKey(const Key('client.alice')), findsOneWidget);
    expect(find.text('Servers'), findsWidgets);
  });

  testWidgets('leave one network: the other stays and is active', (tester) async {
    final w = _World([_fam(), _dacha()])..active = 'n-dacha0000000';
    final (_, c) = await _start(tester, w);
    expect(find.text('Network “Dacha”'), findsOneWidget);
    await tester.tap(find.text('Settings').last);
    await tester.pumpAndSettle();
    await _tapKey(tester, 'settings.connections');
    await tester.tap(find.byKey(const Key('networks.menu.n-dacha0000000')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('networks.leave.n-dacha0000000')));
    await tester.pumpAndSettle();
    expect(find.text('Stop managing “Dacha” here?'), findsOneWidget);
    await tester.tap(find.text('Stop managing it on this device').last);
    await tester.pumpAndSettle();
    // A helper leaves without force.
    expect(w.t.requestsOf('admin.leave').single, <String, dynamic>{});
    expect(c.networks.map((n) => n.id), ['n-fam000000000']);
    expect(c.activeNetwork, 'n-fam000000000');
    expect(find.byKey(const Key('networks.item.n-dacha0000000')), findsNothing);
    expect(find.text('This device no longer manages “Dacha”'), findsOneWidget);
  });

  testWidgets('what the core says about an inactive network stays off the active one’s screens', (tester) async {
    final (w, c) = await _start(tester, _World([_fam(), _dacha()]));
    // A note of another admin's change, from a call on the other network.
    w.t.emit('record.overwritten', {
      'kind': 'client',
      'id': 'c-0',
      'name': 'bob',
      'deleted': false,
      'by': 'a1b2c3d4e5f60718',
      'by_name': 'Mac',
      'network': 'n-dacha0000000',
      'cluster_id': 'c-dacha',
    });
    // Every server refused this device's key, in the other network.
    w.t.methods['usage.list'] = (_) => throw FakeError('admin_key_refused', 'refused', 'n-dacha0000000');
    await expectLater(c.core.call('usage.list'), throwsA(isA<CoreException>()));
    await tester.pumpAndSettle();
    expect(c.adminAccessLost, isFalse);
    expect(find.byKey(const Key('overwrites')), findsNothing);
    expect(find.byKey(const Key('lostAccess')), findsNothing);

    // On the other network's screens they show.
    await c.useNetwork('n-dacha0000000');
    await tester.pumpAndSettle();
    expect(c.adminAccessLost, isTrue);
    expect(find.byKey(const Key('overwrites')), findsOneWidget);
    expect(find.byKey(const Key('lostAccess')), findsOneWidget);
  });

  testWidgets('one list of every network with its roles, linked by cluster ID', (tester) async {
    final work = _Net('n-work00000000', 'c-work', 'Work', state: 'joining');
    final w = _World(
      [_fam(), _dacha(), work],
      accesses: [
        {...profileJson(), 'cluster_id': 'c-fam', 'cluster_name': 'Family'},
        {...profileJson(), 'cluster_id': 'c-usa', 'cluster_name': 'USA'},
      ],
    );
    final (_, c) = await _start(tester, w);
    await tester.tap(find.text('Settings').last);
    await tester.pumpAndSettle();
    await _tapKey(tester, 'settings.connections');
    expect(find.text('Networks'), findsOneWidget);
    final famAccess = w.acc.ids.first;
    // The own network: one row, a connection (in use) and the main device.
    final famRow = find.byKey(Key('connections.item.$famAccess'));
    expect(famRow, findsOneWidget);
    expect(find.descendant(of: famRow, matching: find.text('Main device')), findsOneWidget);
    expect(find.descendant(of: famRow, matching: find.text('In use')), findsOneWidget);
    expect(find.descendant(of: famRow, matching: find.text('Connection')), findsOneWidget);
    expect(find.byKey(const Key('networks.item.n-fam000000000')), findsNothing);
    // A connection only, a managed network only, a join waiting.
    final usaRow = find.byKey(Key('connections.item.${w.acc.ids.last}'));
    expect(find.descendant(of: usaRow, matching: find.text('Main device')), findsNothing);
    final dachaRow = find.byKey(const Key('networks.item.n-dacha0000000'));
    expect(find.descendant(of: dachaRow, matching: find.text('Helper')), findsOneWidget);
    expect(find.descendant(of: dachaRow, matching: find.text('Connection')), findsNothing);
    expect(
      find.descendant(
        of: find.byKey(const Key('networks.item.n-work00000000')),
        matching: find.text('Waiting for confirmation'),
      ),
      findsOneWidget,
    );
    expect(find.byKey(const Key('networks.create')), findsOneWidget);
    expect(find.byKey(const Key('networks.join')), findsOneWidget);

    // Manage the helper network from its menu.
    await tester.tap(find.byKey(const Key('networks.menu.n-dacha0000000')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('networks.manage.n-dacha0000000')));
    await tester.pumpAndSettle();
    expect(c.activeNetwork, 'n-dacha0000000');
    expect(find.descendant(of: dachaRow, matching: find.text('Managing now')), findsOneWidget);
    // The connection in use did not change.
    expect(w.t.requestsOf('profile.use'), isEmpty);

    // The diagnostics list the networks, without a join's answer link.
    final report = await buildDiagnostics(c);
    expect(report, contains('n-work00000000'));
    expect(report, isNot(contains('kvn://r/')));
  });
}
