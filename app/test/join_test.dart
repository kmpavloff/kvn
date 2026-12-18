// A new admin device (docs/ADMINS.md, 3.3 and 8): the invitation from the
// start screen, from the invite screen and from the system; the network's
// name and ID before joining; the answer with its fingerprint; the wait
// and its states; the end; resume after a restart; cancel.
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:kvn_app/ui/settings.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

const _link = 'kvn://a/AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAh';
const _request = 'kvn://r/ZZZZYYYYXXXXWWWWVVVVUUUU';

Map<String, Object?> _joinJson({bool ssh = true}) => {
  'cluster_id': '088fac5a9ab987f7',
  'cluster_name': 'fam',
  'name': 'Pixel',
  'platform': 'android',
  'request': _request,
  'key_id': 'a1b2c3d4e5f60718',
  'fingerprint': 'a1b2 c3d4 e5f6 0718',
  'expires_at': DateTime.now().add(const Duration(minutes: 50)).toUtc().toIso8601String(),
  'ssh': ssh,
};

/// A device that is not in any network yet; [state] is what cluster.state
/// answers (the test changes it).
class _World {
  Map<String, Object?> cluster = clusterJson();
  String? waitId;
  late FakeTransport t;

  Map<String, FakeMethod> methods() => {
    'vpn.state': (_) => {'state': 'stopped'},
    'core.version': (_) => {'version': '0.1.0-dev', 'xray_core': '26.11.9', 'xray_node': '26.11.9', 'api': 1},
    'profile.state': (_) => throw FakeError('not_enrolled', 'no invite accepted'),
    'cluster.state': (_) => cluster,
    'client.list': (_) => {'clients': []},
    'server.list': (_) => {'servers': []},
    'admin.inspect_link': (r) => {
      'cluster_id': '088fac5a9ab987f7',
      'cluster_name': 'fam',
      'name': 'Pixel',
      'expires_at': DateTime.now().add(const Duration(minutes: 50)).toUtc().toIso8601String(),
      'expired': false,
      'ssh': true,
      'nodes': [
        {'address': '203.0.113.5', 'port': 443, 'sni': 'www.samsung.com'},
      ],
    },
    'admin.join': (r) {
      cluster = {...clusterJson(), 'join': _joinJson(ssh: r['ssh'] != false)};
      return _joinJson(ssh: r['ssh'] != false);
    },
    'admin.join_wait': (r) {
      waitId = r['operation_id'] as String;
      return {'operation_id': waitId};
    },
    'admin.join_cancel': (_) {
      cluster = clusterJson();
      if (waitId != null) {
        t.emit('operation.failed', {
          'operation_id': waitId,
          'method': 'admin.join_wait',
          'error': {'code': 'cancelled', 'message': 'cancelled'},
        });
      }
      return {'cancelled': true};
    },
  };

  void progress(String state, [String node = '']) => t.emit('operation.progress', {
    'operation_id': waitId,
    'join': {'state': state, 'node': node},
  });

  void done() {
    cluster = {
      ...clusterJson(initialized: true, servers: 2),
      'name': 'fam',
      'root': false,
      'ssh': true,
      'admin_key': 'a1b2c3d4e5f60718',
    };
    t.emit('operation.done', {'operation_id': waitId, 'method': 'admin.join_wait', 'result': cluster});
  }
}

Future<(_World, FakePlatform, AppController)> _start(WidgetTester tester, [_World? world]) async {
  final w = world ?? _World();
  w.t = FakeTransport(w.methods());
  final p = FakePlatform();
  final c = AppController(core: KvnCore(w.t), platform: p);
  await c.start();
  c.localeValue.value = const Locale('en');
  await tester.pumpWidget(KvnApp(controller: c));
  await tester.pumpAndSettle();
  return (w, p, c);
}

Future<void> _tapKey(WidgetTester tester, String key) async {
  final f = find.byKey(Key(key));
  await tester.ensureVisible(f);
  await tester.pump();
  await tester.tap(f);
}

void main() {
  testWidgets('start screen → invitation → network and ID → answer and fingerprint → wait → done', (tester) async {
    final (w, p, c) = await _start(tester);
    await _tapKey(tester, 'welcome.join');
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('join.link')), 'Open this: $_link');
    await _tapKey(tester, 'join.continue');
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('admin.inspect_link').single, {'link': _link});
    // The network's name and ID before anything happens.
    expect(find.text('Network “fam”'), findsOneWidget);
    expect(find.text('088f ac5a 9ab9 87f7'), findsOneWidget);
    expect(find.textContaining('Make sure this is your network'), findsOneWidget);
    expect(find.textContaining('become a co-owner'), findsOneWidget);
    expect(
      tester.widget<TextField>(find.byKey(const Key('join.name'))).controller!.text,
      'Pixel',
    );
    expect(w.t.requestsOf('admin.join'), isEmpty);

    await _tapKey(tester, 'join.start');
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('admin.join').single, {'link': _link, 'name': 'Pixel'});
    expect(w.t.requestsOf('admin.join_wait'), hasLength(1));
    expect(find.byKey(const Key('join.qr')), findsOneWidget);
    expect(find.text('a1b2 c3d4 e5f6 0718'), findsOneWidget);
    expect(find.byKey(const Key('join.state.waiting')), findsOneWidget);
    await _tapKey(tester, 'join.share');
    await tester.pumpAndSettle();
    expect(p.shared.single, contains(_request));

    w.progress('unreachable');
    await tester.pumpAndSettle();
    expect(find.text('No connection with the servers; trying again…'), findsOneWidget);
    w.progress('waiting');
    await tester.pumpAndSettle();
    expect(find.text('Waiting for confirmation on the main device…'), findsOneWidget);
    w.progress('granted', 'n1');
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('Confirmed. Getting the network’s data…'), findsOneWidget);

    w.done();
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('join.done')), findsOneWidget);
    expect(find.text('This device now manages “fam”'), findsOneWidget);
    expect(find.text('Network ID 088f ac5a 9ab9 87f7'), findsOneWidget);
    expect(c.adminReady, isTrue);
    await _tapKey(tester, 'join.close');
    await tester.pumpAndSettle();
    expect(find.text('Servers'), findsOneWidget);
  });

  testWidgets('the server login can be declined: a helper', (tester) async {
    final (w, _, _) = await _start(tester);
    await _tapKey(tester, 'welcome.join');
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('join.link')), _link);
    await _tapKey(tester, 'join.continue');
    await tester.pumpAndSettle();
    await _tapKey(tester, 'join.ssh');
    await tester.pumpAndSettle();
    expect(find.textContaining('become a helper'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('join.name')), 'My phone');
    await _tapKey(tester, 'join.start');
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('admin.join').single, {'link': _link, 'name': 'My phone', 'ssh': false});
  });

  testWidgets('an admin invitation on the invite screen and from the system goes to the joining', (tester) async {
    final (w, p, _) = await _start(tester);
    await _tapKey(tester, 'welcome.invite');
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('invite.link')), _link);
    await _tapKey(tester, 'invite.continue');
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('profile.inspect'), isEmpty);
    expect(find.text('Network “fam”'), findsOneWidget);

    Navigator.of(tester.element(find.text('Network “fam”'))).popUntil((r) => r.isFirst);
    await tester.pumpAndSettle();
    p.openLink(_link);
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('admin.inspect_link'), hasLength(2));
    expect(find.text('088f ac5a 9ab9 87f7'), findsOneWidget);
  });

  testWidgets('a wait that was going on goes on after a restart; cancel', (tester) async {
    final world = _World()..cluster = {...clusterJson(), 'join': _joinJson()};
    final (w, _, c) = await _start(tester, world);
    // The wait starts by itself, and its screen comes up once.
    expect(w.t.requestsOf('admin.join_wait'), hasLength(1));
    expect(find.byKey(const Key('join.qr')), findsOneWidget);
    expect(find.text('a1b2 c3d4 e5f6 0718'), findsOneWidget);
    expect(c.joinPending, isTrue);

    await _tapKey(tester, 'join.cancel');
    await tester.pumpAndSettle();
    await tester.tap(find.text('Stop adding').last);
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('admin.join_cancel'), hasLength(1));
    expect(c.joinPending, isFalse);
    expect(find.byKey(const Key('welcome.join')), findsOneWidget);
    expect(find.byKey(const Key('join.pending')), findsNothing);
  });

  testWidgets('an expired invitation ends the wait with a plain reason and a retry', (tester) async {
    final world = _World()..cluster = {...clusterJson(), 'join': _joinJson()};
    final (w, _, _) = await _start(tester, world);
    w.t.emit('operation.failed', {
      'operation_id': w.waitId,
      'method': 'admin.join_wait',
      'error': {'code': 'pairing_expired', 'message': 'admin invitation has expired'},
    });
    await tester.pumpAndSettle();
    expect(find.textContaining('The invitation expired before the main device confirmed'), findsOneWidget);
    await _tapKey(tester, 'join.retry');
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('admin.join_wait'), hasLength(2));
  });

  testWidgets('a device that manages the network already is told so, nothing is sent', (tester) async {
    final world = _World()..cluster = {...clusterJson(initialized: true, servers: 1), 'name': 'fam'};
    final (w, p, _) = await _start(tester, world);
    p.openLink(_link);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('join.alreadyAdmin')), findsOneWidget);
    expect(find.text('This device already manages this network.'), findsOneWidget);
    final start = find.byKey(const Key('join.start'));
    await tester.ensureVisible(start);
    expect(tester.widget<ButtonStyleButton>(start).onPressed, isNull);
    expect(w.t.requestsOf('admin.join'), isEmpty);
  });

  testWidgets('a device invite is not taken for an admin invitation', (tester) async {
    await _start(tester);
    await _tapKey(tester, 'welcome.join');
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('join.link')), testInvite);
    await _tapKey(tester, 'join.continue');
    await tester.pumpAndSettle();
    expect(find.text('This is not an administrator invitation. It starts with kvn://a/.'), findsOneWidget);
  });

  testWidgets('an unfinished setup stays (a network of its own) when joining another', (tester) async {
    final world = _World()
      ..cluster = {...clusterJson(initialized: true), 'name': 'mine'};
    final (w, _, c) = await _start(tester, world);
    expect(c.setupUnfinished, isTrue);
    // The start choice, not the admin tabs.
    expect(find.text('Servers'), findsNothing);
    expect(find.text('Continue setting up my server'), findsOneWidget);
    w.t.methods['admin.leave'] = (r) {
      w.cluster = clusterJson();
      return {'aside': 'admin.previous-20261217T101500Z'};
    };
    await _tapKey(tester, 'welcome.join');
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('join.link')), _link);
    await _tapKey(tester, 'join.continue');
    await tester.pumpAndSettle();
    await _tapKey(tester, 'join.start');
    await tester.pumpAndSettle();
    // The core adds the joined network next to the unfinished one: nothing
    // is dropped, nothing asked.
    expect(find.text('Drop the unfinished setup?'), findsNothing);
    expect(w.t.requestsOf('admin.leave'), isEmpty);
    expect(w.t.requestsOf('admin.join'), hasLength(1));
  });

  testWidgets('the diagnostics report leaves the pending answer link out', (tester) async {
    final world = _World()..cluster = {...clusterJson(), 'join': _joinJson()};
    final (_, _, c) = await _start(tester, world);
    final report = await buildDiagnostics(c);
    expect(report, contains('a1b2 c3d4 e5f6 0718'));
    expect(report, isNot(contains('kvn://r/')));
  });
}
