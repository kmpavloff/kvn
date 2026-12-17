// Issue #16: "Connect this device" in one step without any invitation
// shown; the network's name on People, Servers and the connection; a
// connection through someone else's network said plainly, with the switch
// to the own network (working access replaced after a question, the VPN
// reconnected); an invitation reachable in every state; the device-limit
// field says it is a number.
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

const _ownId = '088fac5a9ab987f7';

Map<String, Object?> _ownProfile() => {...profileJson(), 'cluster_id': _ownId, 'cluster_name': 'Family', 'client_name': 'Me'};

class _World {
  Map<String, Object?>? profile;
  final clients = <Map<String, Object?>>[];
  late FakeTransport t;
  int acceptFailures = 0;
  String vpn = 'stopped';

  Map<String, FakeMethod> methods() => {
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
    'cluster.state': (_) => {...clusterJson(initialized: true, servers: 1), 'ssh': true, 'clients': clients.length},
    'profile.state': (_) => profile ?? (throw FakeError('not_enrolled', 'no invite accepted')),
    'client.list': (_) => {'clients': clients},
    'server.list': (_) => {
      'servers': [
        {'name': 'vps1', 'node_id': 'n1', 'status': 'active', 'address': '203.0.113.5', 'vless_port': 443, 'managed': true},
      ],
    },
    'server.status': (_) => {'servers': []},
    'client.add': (r) {
      final c = {'id': 'c-${clients.length + 1}', 'name': r['name'], 'status': 'active', 'devices': 0};
      clients.add(c);
      return c;
    },
    'device.add': (r) => {
      'device_id': 'd-1',
      'name': r['name'],
      'client_id': r['client'],
      'client': 'Me',
      'type': 'app',
      'links': [],
      'invite': {
        'device_id': 'd-1',
        'link': 'kvn://i/SELFINVITE',
        'expires_at': DateTime.now().add(const Duration(hours: 1)).toUtc().toIso8601String(),
      },
    },
    'device.invite': (r) => {
      'device_id': r['device'],
      'link': 'kvn://i/SELFINVITE2',
      'expires_at': DateTime.now().add(const Duration(hours: 1)).toUtc().toIso8601String(),
    },
    'profile.accept': (r) {
      // As the core: working access only with replace, and not while the
      // VPN runs it.
      final cur = profile;
      if (cur != null && (cur['status'] as Map)['state'] != 'revoked') {
        if (r['replace'] != true) throw FakeError('already_enrolled', 'already enrolled');
        if (vpn != 'stopped') throw FakeError('vpn_running', 'stop the VPN first');
      }
      if (acceptFailures > 0) {
        acceptFailures--;
        throw FakeError('failed', 'enroll: timeout');
      }
      profile = _ownProfile();
      t.emit('profile.changed', {'state': profile});
      return profile;
    },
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

Future<(_World, AppController)> _start(WidgetTester tester, [_World? world]) async {
  final w = world ?? _World();
  w.t = FakeTransport(w.methods());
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
}

void main() {
  testWidgets('connect this device: one step, no invitation to see', (tester) async {
    final (w, c) = await _start(tester);
    // People: the network's name and the offer.
    expect(find.text('Network “Family”'), findsOneWidget);
    expect(find.byKey(const Key('connectSelf.card')), findsOneWidget);
    await _tapKey(tester, 'connectSelf.open');
    await tester.pumpAndSettle();
    expect(find.textContaining('no invitation is needed'), findsOneWidget);
    // Sensible names, editable; the device's from the platform.
    expect(tester.widget<TextField>(find.byKey(const Key('connectSelf.person'))).controller!.text, 'Me');
    expect(tester.widget<TextField>(find.byKey(const Key('connectSelf.device'))).controller!.text, 'test');
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('client.add').single, {'name': 'Me'});
    expect(w.t.requestsOf('device.add').single, {
      'client': 'c-1',
      'name': 'test',
      'type': 'app',
      'invite': true,
      'invite_ttl_sec': 3600,
    });
    expect(w.t.requestsOf('profile.accept').single, {'link': 'kvn://i/SELFINVITE'});
    // No link, QR or copy on the way.
    expect(find.textContaining('kvn://'), findsNothing);
    expect(c.hasOwnAccess, isTrue);
    // The connection tab comes first, through this network.
    expect(find.text('Access is on'), findsOneWidget);
    expect(find.byKey(const Key('connectSelf.card')), findsNothing);
  });

  testWidgets('a failed registration is retried with a new invite of the same device', (tester) async {
    final world = _World()..acceptFailures = 1;
    final (w, _) = await _start(tester, world);
    await _tapKey(tester, 'connectSelf.open');
    await tester.pumpAndSettle();
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(find.text('The action did not work.'), findsOneWidget);
    expect(w.t.requestsOf('profile.accept'), hasLength(1));
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('client.add'), hasLength(1));
    expect(w.t.requestsOf('device.add'), hasLength(1));
    expect(w.t.requestsOf('device.invite').single, {'device': 'd-1', 'ttl_sec': 3600});
    expect(w.t.requestsOf('profile.accept').last, {'link': 'kvn://i/SELFINVITE2'});
  });

  testWidgets('through someone else’s network: said, and the switch replaces it after a question', (tester) async {
    final world = _World()..profile = profileJson(); // cluster c1, "Family"
    world.clients.add({'id': 'c-1', 'name': 'bob', 'status': 'active', 'devices': 1});
    final (w, c) = await _start(tester, world);
    expect(c.foreignAccess, isTrue);
    expect(find.byKey(const Key('foreignAccess')), findsOneWidget);
    expect(find.textContaining('This is not your network'), findsOneWidget);
    expect(find.textContaining('cannot yet'), findsNothing);
    await _tapKey(tester, 'foreignAccess.switch');
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('connectSelf.foreign')), findsOneWidget);
    // Cancelled: nothing changes.
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(find.text('Replace the working access?'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('device.add'), isEmpty);
    expect(w.t.requestsOf('profile.accept'), isEmpty);
    // Confirmed: replace.
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    await tester.tap(find.text('Replace'));
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('profile.accept').single, {'link': 'kvn://i/SELFINVITE', 'replace': true});
    expect(c.hasOwnAccess, isTrue);
    expect(c.foreignAccess, isFalse);
    expect(w.t.requestsOf('vpn.stop'), isEmpty);
  });

  testWidgets('people: the offer also while connected through someone else’s network', (tester) async {
    final world = _World()..profile = profileJson();
    world.clients.add({'id': 'c-1', 'name': 'bob', 'status': 'active', 'devices': 1});
    await _start(tester, world);
    await tester.tap(find.text('People'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('connectSelf.card')), findsOneWidget);
    expect(find.textContaining('Switch it to your own network'), findsOneWidget);
  });

  testWidgets('switching while the VPN is on: stopped first, on again through the new access', (tester) async {
    final world = _World()
      ..profile = profileJson()
      ..vpn = 'running';
    world.clients.add({'id': 'c-1', 'name': 'bob', 'status': 'active', 'devices': 1});
    final (w, c) = await _start(tester, world);
    await _tapKey(tester, 'foreignAccess.switch');
    await tester.pumpAndSettle();
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    await tester.tap(find.text('Replace'));
    await tester.pumpAndSettle();
    final order = [
      for (final call in w.t.calls)
        if (call.$1 == 'vpn.stop' || call.$1 == 'profile.accept' || call.$1 == 'vpn.start') call.$1,
    ];
    expect(order, ['vpn.stop', 'profile.accept', 'vpn.start']);
    expect(c.hasOwnAccess, isTrue);
    expect(c.vpn.state, 'running');
  });

  testWidgets('a failed switch keeps the old access and turns the VPN on again', (tester) async {
    final world = _World()
      ..profile = profileJson()
      ..vpn = 'running'
      ..acceptFailures = 1;
    world.clients.add({'id': 'c-1', 'name': 'bob', 'status': 'active', 'devices': 1});
    final (w, c) = await _start(tester, world);
    await _tapKey(tester, 'foreignAccess.switch');
    await tester.pumpAndSettle();
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    await tester.tap(find.text('Replace'));
    await tester.pumpAndSettle();
    expect(find.text('The action did not work.'), findsOneWidget);
    expect(c.profile!.clusterId, 'c1');
    expect(c.foreignAccess, isTrue);
    expect(w.t.requestsOf('vpn.start'), hasLength(1));
    expect(c.vpn.state, 'running');
  });

  testWidgets('access that ended is replaced after a question', (tester) async {
    final world = _World()..profile = profileJson(state: 'revoked', reason: 'device_revoked');
    final (w, _) = await _start(tester, world);
    expect(find.byKey(const Key('foreignAccess.switch')), findsOneWidget);
    await _tapKey(tester, 'foreignAccess.switch');
    await tester.pumpAndSettle();
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(find.text('Replace the old access?'), findsOneWidget);
    await tester.tap(find.text('Replace'));
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('profile.accept'), hasLength(1));
  });

  testWidgets('an invitation is reachable from the main screen and settings, also when connected', (tester) async {
    final world = _World()..profile = _ownProfile();
    world.clients.add({'id': 'c-1', 'name': 'Me', 'status': 'active', 'devices': 1});
    final (w, _) = await _start(tester, world);
    expect(find.byKey(const Key('connection.invite')), findsOneWidget);
    await tester.tap(find.text('Settings'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('settings.invite')), findsOneWidget);
    await _tapKey(tester, 'settings.invite');
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('invite.link')), testInvite);
    await _tapKey(tester, 'invite.continue');
    await tester.pumpAndSettle();
    // Working access: said, replaced only after a question.
    expect(find.byKey(const Key('invite.replaces')), findsOneWidget);
    expect(find.textContaining('connects through “Family”, and that access works'), findsOneWidget);
    await _tapKey(tester, 'invite.accept');
    await tester.pumpAndSettle();
    expect(find.text('Replace the access of this device?'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('profile.accept'), isEmpty);
    await _tapKey(tester, 'invite.accept');
    await tester.pumpAndSettle();
    await tester.tap(find.text('Replace'));
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('profile.accept').single, {'link': testInvite, 'replace': true});
  });

  testWidgets('a client-only app has the invitation on its main screen', (tester) async {
    final t = FakeTransport({
      'vpn.state': (_) => {'state': 'stopped'},
      'vpn.servers': (_) => {'servers': [], 'pinned': ''},
      'core.version': (_) => {'version': '0.1.0-dev', 'xray_core': '26.11.9', 'xray_node': '26.11.9', 'api': 1},
      'cluster.state': (_) => clusterJson(),
      'profile.state': (_) => profileJson(),
    });
    final c = AppController(core: KvnCore(t), platform: FakePlatform());
    await c.start();
    c.localeValue.value = const Locale('en');
    await tester.pumpWidget(KvnApp(controller: c));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('connection.invite')), findsOneWidget);
    await _tapKey(tester, 'connection.invite');
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('invite.link')), findsOneWidget);
  });

  testWidgets('servers: the network’s name under the title', (tester) async {
    await _start(tester);
    await tester.tap(find.text('Servers'));
    await tester.pumpAndSettle();
    expect(find.text('Network “Family”'), findsWidgets);
  });

  testWidgets('the device limit says it is a number; names are text', (tester) async {
    await _start(tester);
    await _tapKey(tester, 'clients.addFirst');
    await tester.pumpAndSettle();
    expect(find.text('How many devices can connect'), findsOneWidget);
    expect(find.textContaining('A number. Empty: no limit.'), findsOneWidget);
    final limit = tester.widget<TextField>(find.byKey(const Key('policy.devices')));
    expect(limit.keyboardType, TextInputType.number);
    final name = tester.widget<TextField>(find.byKey(const Key('client.name')));
    expect(name.keyboardType, isNot(TextInputType.number));
  });
}
