// Restoring control of a network (cluster.recover, docs/M3.md 7.6, 7.8):
// from the welcome screen with what it does and costs, several servers,
// the steps of each server, the result with what to do next (one server
// of several, servers not restored), failures with retry without typing
// again, the passphrase of one server's key, and the continuation from
// the settings of an app that restored a network before.
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

Future<(FakeTransport, AppController)> _pump(WidgetTester tester, Map<String, FakeMethod> methods) async {
  final t = FakeTransport({
    'vpn.state': (_) => {'state': 'stopped'},
    'core.version': (_) => {'version': '0.1.0-dev', 'xray_core': '26.11.9', 'xray_node': '26.11.9', 'api': 1},
    'profile.state': (_) => throw FakeError('not_enrolled', 'no invite accepted'),
    'client.list': (_) => {'clients': []},
    'server.list': (_) => {'servers': []},
    'cluster.recover': (r) => {'operation_id': r['operation_id']},
    ...methods,
  });
  final c = AppController(core: KvnCore(t), platform: FakePlatform());
  await c.start();
  c.localeValue.value = const Locale('en');
  await tester.pumpWidget(KvnApp(controller: c));
  await tester.pumpAndSettle();
  return (t, c);
}

Future<void> _tap(WidgetTester tester, String key) async {
  final f = find.byKey(Key(key));
  await tester.ensureVisible(f);
  await tester.pump();
  await tester.tap(f);
}

String _field(WidgetTester tester, String key) => tester
    .widget<TextField>(find.descendant(of: find.byKey(Key(key)), matching: find.byType(TextField)))
    .controller!
    .text;

/// Emits a step of server [server] of operation [id].
void _step(
  FakeTransport t,
  String id,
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
    'message': 'english $step',
    'server': server,
    if (messageId.isNotEmpty) 'message_id': messageId,
    if (args.isNotEmpty) 'message_args': args,
  },
});

/// The logins of [server]: connect, root access, the cluster key.
void _login(FakeTransport t, String id, String server) {
  _step(t, id, server, 'connect', 'running');
  _step(t, id, server, 'connect', 'done', 'connect.root', {'address': '$server:22'});
  _step(t, id, server, 'root-access', 'skipped', 'root_access.not_needed');
  _step(t, id, server, 'ssh-key', 'done', 'ssh_key.done');
}

void _moved(FakeTransport t, String id, String server) => _step(t, id, server, 'reroot', 'done', 'reroot.done', {
  'node': 'n-$server',
  'from': 'old',
  'to': 'new',
  'backup': '/var/lib/kvn/backup',
});

const _a = '203.0.113.5';
const _b = '198.51.100.7';

/// The welcome screen's way in: past the explanation, the form.
Future<void> _openFromWelcome(WidgetTester tester) async {
  await _tap(tester, 'welcome.recover');
  await tester.pumpAndSettle();
  expect(find.byKey(const Key('recover.intro')), findsOneWidget);
  await _tap(tester, 'recover.continue');
  await tester.pumpAndSettle();
}

Future<String> _startWith(WidgetTester tester, FakeTransport t, List<(String, String)> servers) async {
  for (final (i, (host, password)) in servers.indexed) {
    if (i > 0) {
      await _tap(tester, 'recover.add');
      await tester.pumpAndSettle();
    }
    await tester.enterText(find.byKey(Key('recover.$i.host')), host);
    await tester.enterText(find.byKey(Key('recover.$i.password')), password);
  }
  await _tap(tester, 'recover.start');
  await tester.pump();
  await tester.pump();
  return t.requestsOf('cluster.recover').last['operation_id'] as String;
}

void main() {
  testWidgets('welcome → explained → two servers → steps by server → what next', (tester) async {
    var cluster = clusterJson();
    final (t, c) = await _pump(tester, {'cluster.state': (_) => cluster});
    await _tap(tester, 'welcome.recover');
    await tester.pumpAndSettle();
    // What it does and costs, in plain words.
    expect(find.text('What stays'), findsOneWidget);
    expect(find.text('What changes'), findsOneWidget);
    expect(find.textContaining('loses control of the network for good'), findsOneWidget);
    await _tap(tester, 'recover.continue');
    await tester.pumpAndSettle();
    expect(find.textContaining('at least two'), findsOneWidget);

    final id = await _startWith(tester, t, [(_a, 'pw-one'), (_b, 'pw-two')]);
    final req = t.requestsOf('cluster.recover').single;
    expect(req['hosts'], [
      {'host': _a, 'port': 22, 'user': 'root', 'password': 'pw-one'},
      {'host': _b, 'port': 22, 'user': 'root', 'password': 'pw-two'},
    ]);
    expect(req.containsKey('host'), isFalse);

    t.emit('operation.started', {'operation_id': id, 'method': 'cluster.recover'});
    _step(t, id, _a, 'connect', 'running');
    t.emit('operation.progress', {'operation_id': id, 'log': 'trusting host key SHA256:AbCd0123 on first use'});
    _login(t, id, _a);
    _step(t, id, _b, 'connect', 'running');
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('Restoring control'), findsOneWidget);
    expect(find.byKey(const Key('recover.state.$_a.loggedIn')), findsOneWidget);
    expect(find.byKey(const Key('recover.state.$_b.loggingIn')), findsOneWidget);
    expect(find.textContaining('SHA256:AbCd0123'), findsOneWidget);
    // The step list of the server logging in, in the app's language.
    expect(find.byKey(const Key('step.$_b/connect')), findsOneWidget);
    expect(find.text('pw-one'), findsNothing);

    _login(t, id, _b);
    for (final s in [_a, _b]) {
      _step(t, id, s, 'reroot', 'progress', 'reroot.resigned', {'count': '12'});
    }
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.byKey(const Key('recover.state.$_a.moving')), findsOneWidget);
    expect(find.byKey(const Key('recover.state.$_b.loggedIn')), findsOneWidget);
    _moved(t, id, _a);
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.byKey(const Key('recover.state.$_a.moved')), findsOneWidget);
    expect(find.byKey(const Key('recover.state.$_b.moving')), findsOneWidget);
    _moved(t, id, _b);
    cluster = {
      ...clusterJson(initialized: true, servers: 2),
      'recovery': {
        'old_cluster_id': 'old',
        'unrecovered': ['vps3'],
      },
    };
    t.emit('operation.done', {
      'operation_id': id,
      'method': 'cluster.recover',
      'result': {
        'cluster_id': 'new',
        'old_cluster_id': 'old',
        'cluster_name': 'Family',
        'servers': [
          {'name': 'vps1', 'host': _a, 'node_id': 'n1', 'already': false},
          {'name': 'vps2', 'host': _b, 'node_id': 'n2', 'already': false},
        ],
        'removed_ssh_keys': 2,
        'other_servers': 1,
        'others': ['vps3'],
      },
    });
    await tester.pumpAndSettle();
    expect(find.text('This device now manages «Family»'), findsOneWidget);
    expect(find.text('On the new key: vps1, vps2'), findsOneWidget);
    expect(find.byKey(const Key('recover.next.devices')), findsOneWidget);
    expect(find.byKey(const Key('recover.next.oneServer')), findsNothing);
    expect(find.textContaining('Not restored yet: vps3'), findsOneWidget);
    expect(c.isAdmin, isTrue);

    await _tap(tester, 'recover.done');
    await tester.pumpAndSettle();
    expect(find.text('People'), findsWidgets);
  });

  testWidgets('one server of several: apps need a second server or new invites', (tester) async {
    var cluster = clusterJson();
    final (t, _) = await _pump(tester, {'cluster.state': (_) => cluster});
    await _openFromWelcome(tester);
    final id = await _startWith(tester, t, [(_a, 'pw')]);
    _login(t, id, _a);
    _moved(t, id, _a);
    cluster = clusterJson(initialized: true, servers: 1);
    t.emit('operation.done', {
      'operation_id': id,
      'method': 'cluster.recover',
      'result': {
        'cluster_name': 'Family',
        'servers': [
          {'name': 'vps1', 'host': _a, 'node_id': 'n1', 'already': false},
        ],
        'others': ['vps2'],
      },
    });
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('recover.next.oneServer')), findsOneWidget);
    expect(find.byKey(const Key('recover.next.devices')), findsNothing);
  });

  testWidgets('a failed login changes nothing; retry and change keep what was typed', (tester) async {
    final (t, _) = await _pump(tester, {'cluster.state': (_) => clusterJson()});
    await _openFromWelcome(tester);
    final id = await _startWith(tester, t, [(_a, 'pw-a'), (_b, 'pw-b')]);
    _login(t, id, _a);
    _step(t, id, _b, 'connect', 'running');
    _step(t, id, _b, 'connect', 'failed', 'connect.rejected', {'user': 'root'});
    await tester.pump();
    t.emit('operation.failed', {
      'operation_id': id,
      'method': 'cluster.recover',
      'error': {'code': 'ssh_auth_failed', 'message': '$_b: ssh: handshake failed'},
    });
    await tester.pumpAndSettle();
    expect(find.text('The server did not accept the user name, password or key.'), findsOneWidget);
    expect(find.text('Nothing changed on the servers.'), findsOneWidget);
    expect(find.byKey(const Key('recover.state.$_a.unchanged')), findsOneWidget);
    expect(find.byKey(const Key('recover.state.$_b.failed')), findsOneWidget);

    // Retry: the same request, nothing typed again.
    await _tap(tester, 'recover.retry');
    await tester.pump();
    await tester.pump();
    final reqs = t.requestsOf('cluster.recover');
    expect(reqs, hasLength(2));
    expect(reqs[1]['hosts'], reqs[0]['hosts']);
    expect(reqs[1]['operation_id'], isNot(reqs[0]['operation_id']));
    t.emit('operation.failed', {
      'operation_id': reqs[1]['operation_id'],
      'method': 'cluster.recover',
      'error': {'code': 'ssh_auth_failed', 'message': 'again'},
    });
    await tester.pumpAndSettle();

    // Change: the form as it was.
    await _tap(tester, 'recover.edit');
    await tester.pumpAndSettle();
    expect(_field(tester, 'recover.0.host'), _a);
    expect(_field(tester, 'recover.1.host'), _b);
    expect(_field(tester, 'recover.1.password'), 'pw-b');
  });

  testWidgets('a move that stops says which servers are on the new key', (tester) async {
    final (t, _) = await _pump(tester, {'cluster.state': (_) => clusterJson()});
    await _openFromWelcome(tester);
    final id = await _startWith(tester, t, [(_a, 'x'), (_b, 'y')]);
    _login(t, id, _a);
    _login(t, id, _b);
    _moved(t, id, _a);
    _step(t, id, _b, 'reroot', 'failed');
    await tester.pump();
    t.emit('operation.failed', {
      'operation_id': id,
      'method': 'cluster.recover',
      'error': {'code': 'failed', 'message': '$_b: reroot failed; already moved: $_a (repeat the command to finish)'},
    });
    await tester.pumpAndSettle();
    expect(find.textContaining('Already on the new key: $_a.'), findsOneWidget);
    expect(find.text('Nothing changed on the servers.'), findsNothing);
  });

  testWidgets('servers of different networks are explained for recovery', (tester) async {
    final (t, _) = await _pump(tester, {'cluster.state': (_) => clusterJson()});
    await _openFromWelcome(tester);
    final id = await _startWith(tester, t, [(_a, 'x'), (_b, 'y')]);
    t.emit('operation.failed', {
      'operation_id': id,
      'method': 'cluster.recover',
      'error': {'code': 'foreign_cluster', 'message': '$_b is in cluster b, not a'},
    });
    await tester.pumpAndSettle();
    expect(find.textContaining('belong to different kvn networks'), findsOneWidget);
  });

  testWidgets('the same server twice is refused before anything is sent', (tester) async {
    final (t, _) = await _pump(tester, {'cluster.state': (_) => clusterJson()});
    await _openFromWelcome(tester);
    await tester.enterText(find.byKey(const Key('recover.0.host')), _a);
    await _tap(tester, 'recover.add');
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('recover.1.host')), _a);
    await _tap(tester, 'recover.start');
    await tester.pumpAndSettle();
    expect(find.text('This server is already in the list'), findsOneWidget);
    expect(t.requestsOf('cluster.recover'), isEmpty);
    // Removing the second one is fine.
    await _tap(tester, 'recover.1.remove');
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('recover.1.host')), findsNothing);
  });

  testWidgets("an encrypted key: the passphrase of the server the core names, the key kept", (tester) async {
    final key = testOpenSshKey('aes256-ctr');
    final (t, _) = await _pump(tester, {
      'cluster.state': (_) => clusterJson(),
      'cluster.recover': (r) {
        final hosts = (r['hosts'] as List).cast<Map>();
        if (hosts[1]['identity_passphrase'] != 'right') {
          throw FakeError('identity_passphrase_wrong', 'identity_passphrase does not open the identity_pem key of $_b');
        }
        return {'operation_id': r['operation_id']};
      },
    });
    await _openFromWelcome(tester);
    await tester.enterText(find.byKey(const Key('recover.0.host')), _a);
    await tester.enterText(find.byKey(const Key('recover.0.password')), 'pw');
    await _tap(tester, 'recover.add');
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('recover.1.host')), _b);
    await tester.ensureVisible(find.text('SSH key').last);
    await tester.tap(find.text('SSH key').last);
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('recover.1.key')), key);
    await tester.pump();
    expect(find.byKey(const Key('recover.1.passphrase')), findsOneWidget);
    expect(find.byKey(const Key('recover.0.passphrase')), findsNothing);
    await tester.enterText(find.byKey(const Key('recover.1.passphrase')), 'wrong');
    await _tap(tester, 'recover.start');
    await tester.pumpAndSettle();
    final first = t.requestsOf('cluster.recover').single;
    expect((first['hosts'] as List)[1], {
      'host': _b,
      'port': 22,
      'user': 'root',
      'identity_pem': '$key\n',
      'identity_passphrase': 'wrong',
    });
    // Back to the form: the error at that server's passphrase, its key and
    // the first server's password kept.
    expect(find.text('Wrong passphrase. Check it and try again.'), findsOneWidget);
    expect(_field(tester, 'recover.1.key'), key);
    expect(_field(tester, 'recover.1.passphrase'), isEmpty);
    expect(_field(tester, 'recover.0.password'), 'pw');
    await tester.enterText(find.byKey(const Key('recover.1.passphrase')), 'right');
    await _tap(tester, 'recover.start');
    await tester.pump();
    await tester.pump();
    expect(t.requestsOf('cluster.recover'), hasLength(2));
    expect(find.text('Restoring control'), findsOneWidget);
  });

  testWidgets('settings: a client-only app offers recovery; a recovered one the remaining servers', (tester) async {
    final (_, c) = await _pump(tester, {'cluster.state': (_) => clusterJson(), 'profile.state': (_) => profileJson()});
    expect(c.isClient, isTrue);
    await tester.tap(find.byIcon(Icons.settings_outlined).first);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('settings.recover')), findsOneWidget);
    expect(find.byKey(const Key('settings.recoverMore')), findsNothing);
    expect(find.byKey(const Key('settings.admins')), findsNothing);
  });

  testWidgets('continuing a recovery from settings: straight to the servers, the remaining named', (tester) async {
    final (t, _) = await _pump(tester, {
      'cluster.state': (_) => {
        ...clusterJson(initialized: true, servers: 1),
        'recovery': {
          'old_cluster_id': 'old',
          'unrecovered': ['vps3'],
        },
      },
    });
    await tester.tap(find.text('Settings'));
    await tester.pumpAndSettle();
    expect(find.text('Not restored yet: vps3'), findsOneWidget);
    expect(find.byKey(const Key('settings.recover')), findsNothing);
    await _tap(tester, 'settings.recoverMore');
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('recover.intro')), findsNothing);
    expect(find.textContaining('vps3'), findsOneWidget);
    expect(find.text('Move to this device’s key'), findsOneWidget);
    final id = await _startWith(tester, t, [('192.0.2.44', 'pw')]);
    expect(t.requestsOf('cluster.recover').single['hosts'], [
      {'host': '192.0.2.44', 'port': 22, 'user': 'root', 'password': 'pw'},
    ]);
    expect(id, isNotEmpty);
  });
}
