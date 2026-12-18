// The admin's servers (docs/M3.md 6.5, 7.2-7.5): the list with each
// server's role and a line about its health and sync, the single-server
// hint, the detail with the sync per neighbour and the actions (role,
// upgrade, removal with the "broken into" choice and the last-server
// guard), and the upgrade progress grouped by server.
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/core/models.dart';
import 'package:kvn_app/l10n/app_localizations.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:kvn_app/ui/common.dart';
import 'package:kvn_app/ui/servers.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

final _now = DateTime.utc(2026, 12, 16, 10);
String _t(Duration ago) => _now.subtract(ago).toIso8601String();

Map<String, Object?> _server(String name, {String status = 'active', bool managed = true}) => {
  'name': name,
  'host': managed ? '203.0.113.${name.codeUnitAt(3) - 48}' : '',
  'ssh_port': 22,
  'node_id': 'n-$name',
  'status': status,
  'address': '203.0.113.${name.codeUnitAt(3) - 48}',
  'vless_port': 443,
  'sni': 'www.samsung.com',
  'host_key': managed ? 'SHA256:x' : '',
  'managed': managed,
};

Map<String, Object?> _peer(
  String name, {
  bool inSync = true,
  String error = '',
  Duration ago = const Duration(seconds: 12),
}) => {'node_id': 'n-$name', 'name': name, 'last_sync': _t(ago), 'in_sync': inSync, 'error': error};

Map<String, Object?> _health({
  List<Map<String, Object?>> peers = const [],
  Map<String, Object?>? via,
  String version = '0.1.0',
  List<String>? features,
}) => {
  'node_id': 'n',
  'agent_version': version,
  'xray_version': '26.11.9',
  'xray_running': true,
  'xray_users': 4,
  'cpu_percent': 3.0,
  'mem_used': 300000000,
  'mem_total': 1000000000,
  'disk_used': 4000000000,
  'disk_total': 20000000000,
  'uptime_sec': 86400,
  'time': _now.toIso8601String(),
  'peers': peers,
  'via': ?via,
  'features': ?features,
};

/// The statuses of the fleet in [_fleet].
List<Map<String, Object?>> _statuses() => [
  {
    'name': 'vps1',
    'path': 'vless',
    'health': _health(
      peers: [_peer('vps2'), _peer('vps3')],
      features: ['reenroll', 'peers', 'enroll_obs', 'node_removal', 'admin_vless', 'routing'],
    ),
  },
  {
    'name': 'vps2',
    'problem': 'unreachable',
    'error': 'connection refused',
    'health': _health(
      peers: [_peer('vps1')],
      via: {'node_id': 'n-vps1', 'name': 'vps1', 'report_time': _now.toIso8601String(), 'age_sec': 40},
    ),
  },
  {
    'name': 'vps3',
    'outdated': true,
    'health': _health(version: '0.0.9', features: ['reenroll', 'peers']),
  },
  {
    'name': 'vps4',
    'health': _health(
      peers: [_peer('vps1', inSync: false, error: 'unreachable: timeout', ago: const Duration(minutes: 12))],
    ),
  },
  {'name': 'vps5', 'problem': 'not_managed', 'error': 'this device cannot log in to it'},
];

Map<String, FakeMethod> _fleet({List<Map<String, Object?>>? servers, List<Map<String, Object?>>? statuses}) => {
  'cluster.state': (_) => clusterJson(initialized: true, servers: 3),
  'profile.state': (_) => throw FakeError('not_enrolled', 'no invite accepted'),
  'vpn.state': (_) => {'state': 'stopped'},
  'client.list': (_) => {'clients': []},
  'server.list': (_) => {
    'servers':
        servers ??
        [
          _server('vps1'),
          _server('vps2'),
          _server('vps3', status: 'retiring'),
          _server('vps4'),
          _server('vps5', managed: false),
        ],
  },
  'server.status': (r) {
    final all = statuses ?? _statuses();
    final name = r['name'] as String?;
    return {
      'servers': [
        for (final s in all)
          if (name == null || s['name'] == name) s,
      ],
    };
  },
};

Future<(FakeTransport, AppController)> _pump(WidgetTester tester, Map<String, FakeMethod> methods) async {
  tester.view.physicalSize = const Size(900, 1600);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  final t = FakeTransport(methods);
  final c = AppController(core: KvnCore(t), platform: FakePlatform());
  await c.start();
  c.localeValue.value = const Locale('en');
  await tester.pumpWidget(KvnApp(controller: c));
  await tester.pumpAndSettle();
  await tester.tap(find.text('Servers').last);
  await tester.pumpAndSettle();
  return (t, c);
}

String _line(WidgetTester tester, String name) {
  final row = find.byKey(Key('server.$name.line'));
  return tester.widget<Text>(find.descendant(of: row, matching: find.byType(Text))).data!;
}

void main() {
  final en = lookupAppLocalizations(const Locale('en'));

  group('the second line', () {
    ServerInfo info({bool managed = true}) => ServerInfo.fromJson(_server('vps1', managed: managed));
    ServerHealth h(Map<String, Object?> j) => ServerHealth.fromJson({'name': 'vps1', ...j});

    test('variants', () {
      expect(serverLine(en, info(), null), isNull);
      expect(
        serverLine(
          en,
          info(),
          h({
            'health': _health(peers: [_peer('vps2')]),
          }),
        ),
        ('In sync', Tone.good),
      );
      expect(serverLine(en, info(), h({'health': _health()})), ('The server works', Tone.good));
      expect(serverLine(en, info(), h({'outdated': true, 'health': _health()})), ('Agent outdated', Tone.warn));
      expect(
        serverLine(
          en,
          info(),
          h({
            'health': _health(
              peers: [_peer('vps2', inSync: false, error: 'x', ago: const Duration(minutes: 12))],
            ),
          }),
        ),
        ('No exchange with vps2 for 12 min', Tone.warn),
      );
      expect(
        serverLine(
          en,
          info(),
          h({
            'health': _health(peers: [_peer('vps2', inSync: false)]),
          }),
        ),
        ('Syncing with vps2', Tone.neutral),
      );
      expect(
        serverLine(
          en,
          info(),
          h({
            'problem': 'unreachable',
            'health': _health(via: {'name': 'vps2', 'age_sec': 40}),
          }),
        ),
        ('Not responding · as reported by vps2 40 s ago', Tone.warn),
      );
      expect(serverLine(en, info(), h({'problem': 'unreachable'})), ('Not responding', Tone.bad));
      expect(serverLine(en, info(managed: false), h({'problem': 'not_managed'})), (
        'Not managed from this device',
        Tone.neutral,
      ));
      // No SSH from here, but reached inside VLESS: like any other server.
      expect(
        serverLine(
          en,
          info(managed: false),
          h({
            'path': 'vless',
            'health': _health(peers: [_peer('vps2')]),
          }),
        ),
        ('In sync', Tone.good),
      );
      expect(serverLine(en, info(managed: false), h({'problem': 'unreachable'})), ('Not responding', Tone.bad));
      final down = h({
        'health': {..._health(), 'xray_running': false},
      });
      expect(serverLine(en, info(), down)!.$2, Tone.bad);
    });

    test('the step of a server carries its name', () {
      final p =
          OperationProgress.fromData({
                'step': {
                  'step': 'peers',
                  'title': 'Wait',
                  'status': 'done',
                  'server': 'vps2',
                  'message_id': 'peers.in_sync',
                },
              })!
              as StepProgress;
      expect(p.server, 'vps2');
    });
  });

  testWidgets('list: role, health and sync per server, upgrade all', (tester) async {
    final (t, _) = await _pump(tester, _fleet());
    expect(_line(tester, 'vps1'), 'In sync');
    expect(_line(tester, 'vps2'), 'Not responding · as reported by vps1 40 s ago');
    expect(_line(tester, 'vps3'), 'Agent outdated');
    expect(_line(tester, 'vps4'), 'No exchange with vps1 for 12 min');
    expect(_line(tester, 'vps5'), 'Not managed from this device');
    expect(find.text('Retiring'), findsOneWidget);
    expect(find.byKey(const Key('servers.oneHint')), findsNothing);

    t.methods['server.upgrade'] = (r) => {'operation_id': r['operation_id']};
    await tester.ensureVisible(find.byKey(const Key('servers.upgradeAll')));
    await tester.tap(find.byKey(const Key('servers.upgradeAll')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Upgrade'));
    await tester.pumpAndSettle();
    expect(t.requestsOf('server.upgrade').single['all'], isTrue);
    // The servers it will go through, in order, the unmanaged one not.
    for (final s in ['vps1', 'vps2', 'vps3', 'vps4']) {
      expect(find.byKey(Key('upgrade.state.$s.waiting')), findsOneWidget);
    }
    expect(find.byKey(const Key('upgrade.server.vps5')), findsNothing);
  });

  testWidgets('one server: a quiet hint to add a second', (tester) async {
    await _pump(tester, _fleet(servers: [_server('vps1')], statuses: [_statuses().first]));
    expect(find.byKey(const Key('servers.oneHint')), findsOneWidget);
    expect(find.textContaining('Add a second server at another hoster'), findsOneWidget);
  });

  testWidgets('detail: sync per neighbour, role changes with the last-server guard', (tester) async {
    final (t, _) = await _pump(tester, _fleet());
    var calls = 0;
    t.methods['server.set'] = (r) {
      calls++;
      if (r['force'] != true && r['status'] == 'excluded') throw FakeError('last_server', 'only active server');
      return {..._server('vps1'), 'status': r['status']};
    };
    await tester.tap(find.byKey(const Key('server.vps1')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('server.sync')), findsOneWidget);
    expect(find.text('in sync · 12 s ago'), findsNWidgets(2));
    expect(find.byKey(const Key('server.set.active')), findsNothing);

    await tester.tap(find.byKey(const Key('server.set.retiring')));
    await tester.pumpAndSettle();
    expect(t.requestsOf('server.set').last, {'name': 'vps1', 'status': 'retiring'});
    // Now retiring: "return" is offered.
    expect(find.byKey(const Key('server.set.active')), findsOneWidget);

    await tester.tap(find.byKey(const Key('server.set.excluded')));
    await tester.pumpAndSettle();
    expect(find.text('This is the only working server'), findsOneWidget);
    await tester.tap(find.text('Continue'));
    await tester.pumpAndSettle();
    expect(calls, 3);
    expect(t.requestsOf('server.set').last, {'name': 'vps1', 'status': 'excluded', 'force': true});
  });

  testWidgets('detail: health from a neighbour report, outdated agent, not managed', (tester) async {
    await _pump(tester, _fleet());
    await tester.tap(find.byKey(const Key('server.vps1')));
    await tester.pumpAndSettle();
    expect(
      find.descendant(of: find.byKey(const Key('server.channel')), matching: find.text('the VPN channel (VLESS)')),
      findsOneWidget,
    );
    expect(find.byKey(const Key('server.noRouting')), findsNothing);
    await tester.pageBack();
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('server.vps2')));
    await tester.pumpAndSettle();
    expect(find.text('As reported by vps1 40 s ago'), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('server.vps3')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('server.outdated')), findsOneWidget);
    // Its agent does not hand the network's rules to devices (M5.4).
    expect(find.text('Devices do not get the network’s rules through this server — update it.'), findsOneWidget);
    expect(find.byKey(const Key('server.upgrade')), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('server.vps5')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('server.notManaged')), findsOneWidget);
    expect(find.byKey(const Key('server.upgrade')), findsNothing);
    expect(find.byKey(const Key('server.remove')), findsOneWidget);
  });

  testWidgets('remove: plain confirmation, compromised, last server -> force, advice', (tester) async {
    final (t, _) = await _pump(tester, _fleet());
    t.methods['server.remove'] = (r) {
      if (r['force'] != true) throw FakeError('last_server', 'only active server');
      return {
        'name': 'vps1',
        'node_id': 'n-vps1',
        'compromised': r['compromised'] == true,
        'uninstalled': false,
        'warnings': ['vps1 is not reachable: kvn stays installed there'],
        'devices': 7,
      };
    };
    await tester.tap(find.byKey(const Key('server.vps1')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('server.remove')));
    await tester.tap(find.byKey(const Key('server.remove')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('server.removeDialog')), findsOneWidget);
    expect(find.textContaining('traffic this month still counts'), findsOneWidget);
    expect(find.textContaining('may have got into the server'), findsOneWidget);
    // Cancel changes nothing.
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(t.requestsOf('server.remove'), isEmpty);

    await tester.tap(find.byKey(const Key('server.remove')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('server.removeCompromised')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('server.removeConfirm')));
    await tester.pumpAndSettle();
    expect(t.requestsOf('server.remove').single, {'name': 'vps1', 'compromised': true});
    expect(find.text('This is the only working server'), findsOneWidget);
    await tester.tap(find.text('Continue'));
    await tester.pumpAndSettle();
    expect(t.requestsOf('server.remove').last, {'name': 'vps1', 'compromised': true, 'force': true});
    expect(find.byKey(const Key('server.removed')), findsOneWidget);
    expect(find.textContaining('devices: 7'), findsOneWidget);
    expect(find.textContaining('kvn stays installed there'), findsOneWidget);
    await tester.tap(find.text('Done'));
    await tester.pumpAndSettle();
    // Back on the list.
    expect(find.byKey(const Key('servers.upgradeAll')), findsOneWidget);
  });

  testWidgets('upgrade: steps grouped by server, stops at the failing one', (tester) async {
    final (t, _) = await _pump(tester, _fleet());
    t.methods['server.upgrade'] = (r) => {'operation_id': r['operation_id']};
    await tester.tap(find.byKey(const Key('server.vps1')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('server.upgrade')));
    await tester.tap(find.byKey(const Key('server.upgrade')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Upgrade'));
    await tester.pumpAndSettle();
    final req = t.requestsOf('server.upgrade').single;
    expect(req['names'], ['vps1']);
    final id = req['operation_id'] as String;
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
        'message': 'english',
        'server': server,
        if (messageId.isNotEmpty) 'message_id': messageId,
        if (args.isNotEmpty) 'message_args': args,
      },
    });
    step('vps1', 'connect', 'done', 'connect.root', {'address': '203.0.113.1:22'});
    step('vps1', 'agent', 'done', 'agent.done', {'sha256': '0123456789abcdef'});
    step('vps1', 'peers', 'running');
    step('vps1', 'peers', 'progress', 'peers.waiting', {'pending': 'vps2'});
    await tester.pump();
    await tester.pump();
    expect(find.byKey(const Key('upgrade.state.vps1.running')), findsOneWidget);
    expect(find.text('Waiting for vps2'), findsOneWidget);
    expect(find.byKey(const Key('step.vps1/peers')), findsOneWidget);
    step('vps1', 'peers', 'done', 'peers.in_sync', {'count': '2'});
    // A server the screen did not know comes after (the core decides).
    step('vps2', 'connect', 'done', 'connect.root', {'address': '203.0.113.2:22'});
    step('vps2', 'agent', 'failed', 'agent.newer', {'installed': '0.3.0', 'new': '0.2.0'});
    await tester.pump();
    await tester.pump();
    expect(find.byKey(const Key('upgrade.state.vps1.done')), findsOneWidget);
    expect(find.byKey(const Key('step.vps1/peers')), findsNothing); // collapsed
    t.emit('operation.failed', {
      'operation_id': id,
      'method': 'server.upgrade',
      'error': {'code': 'agent_newer', 'message': 'upgrade stopped at vps2'},
    });
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('upgrade.state.vps2.failed')), findsOneWidget);
    expect(find.text('The upgrade stopped at vps2'), findsOneWidget);
    expect(find.text('Upgraded: vps1'), findsOneWidget);
    expect(find.textContaining('newer agent (0.3.0) than this app (0.2.0)'), findsOneWidget);
    expect(find.text(en.errAgentNewer), findsOneWidget);
    expect(find.byKey(const Key('upgrade.close')), findsOneWidget);
  });
}
