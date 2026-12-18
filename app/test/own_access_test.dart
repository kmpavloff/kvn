// Issue #16: "Connect this device" in one step without any invitation
// shown; the network's name on People, Servers and the connection; an
// invitation reachable in every state; the device-limit field says it is a
// number. Issue #17: the own network's connection is added next to the
// others (nothing replaced, no question); no banner about a connection
// through another network (the main screen names the network and switches
// it). "Connect this device" never adds a second person for the same app:
// a device the network knows already is found by its ID.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

const _ownId = '088fac5a9ab987f7';

Map<String, Object?> _ownProfile({String device = 'd-own'}) => {
  ...profileJson(),
  'cluster_id': _ownId,
  'cluster_name': 'Family',
  'device_id': device,
  'client_name': 'Me',
};

class _World {
  _World({Map<String, Object?>? profile}) {
    if (profile != null) acc.add(profile);
    acc.active = acc.ids.isEmpty ? '' : acc.ids.first;
    acc.acceptState = (_) {
      // The invited device is enrolled now.
      for (final d in devices) {
        if (d['id'] == invited) d['enrolled_at'] = '2026-12-18T10:00:00Z';
      }
      return _ownProfile(device: invited);
    };
    acc.vpnOn = () => vpn != 'stopped';
  }

  final acc = FakeAccesses();
  final clients = <Map<String, Object?>>[];

  /// The managed network's devices (device.list).
  final devices = <Map<String, Object?>>[];

  /// The device of the last invite.
  String invited = '';
  late FakeTransport t;
  String vpn = 'stopped';

  set acceptFailures(int n) => acc.failNextAccept = n > 0 ? 'failed' : null;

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
    'cluster.state': (_) => {...clusterJson(initialized: true, servers: 1), 'ssh': true, 'clients': clients.length},
    'client.list': (_) => {'clients': clients},
    'device.list': (_) => {'devices': devices},
    'server.list': (_) => {
      'servers': [
        {
          'name': 'vps1',
          'node_id': 'n1',
          'status': 'active',
          'address': '203.0.113.5',
          'vless_port': 443,
          'managed': true,
        },
      ],
    },
    'server.status': (_) => {'servers': []},
    'client.add': (r) {
      final c = {'id': 'c-${clients.length + 1}', 'name': r['name'], 'status': 'active', 'devices': 0};
      clients.add(c);
      return c;
    },
    'device.add': (r) {
      final id = 'd-self-${devices.length + 1}';
      final client = clients.firstWhere((c) => c['id'] == r['client']);
      devices.add({
        'id': id,
        'name': r['name'],
        'client_id': r['client'],
        'client_name': client['name'],
        'type': 'app',
      });
      invited = id;
      return {
        'device_id': id,
        'name': r['name'],
        'client_id': r['client'],
        'client': client['name'],
        'type': 'app',
        'links': [],
        'invite': {
          'device_id': id,
          'link': 'kvn://i/SELFINVITE',
          'expires_at': DateTime.now().add(const Duration(hours: 1)).toUtc().toIso8601String(),
        },
      };
    },
    'device.invite': (r) {
      invited = r['device'] as String;
      return {
        'device_id': r['device'],
        'link': 'kvn://i/SELFINVITE2',
        'expires_at': DateTime.now().add(const Duration(hours: 1)).toUtc().toIso8601String(),
      };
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
}

/// Opens "Connect this device" from the offer on People.
Future<void> _openConnectSelf(WidgetTester tester) async {
  if (find.byKey(const Key('connectSelf.open')).evaluate().isEmpty) {
    await tester.tap(find.text('People'));
    await tester.pumpAndSettle();
  }
  await _tapKey(tester, 'connectSelf.open');
  await tester.pumpAndSettle();
}

/// Back from "Connect this device" to People.
Future<void> _back(WidgetTester tester) async {
  await tester.pageBack();
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('connect this device: one step, no invitation to see', (tester) async {
    final (w, c) = await _start(tester);
    // People: the network's name and the offer.
    expect(find.text('Network “Family”'), findsOneWidget);
    expect(find.byKey(const Key('connectSelf.card')), findsOneWidget);
    await _openConnectSelf(tester);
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
    expect(c.selfDevice?.device, 'd-self-1');
    // The connection tab comes first, through this network.
    expect(find.text('Access is on'), findsOneWidget);
    expect(find.byKey(const Key('connectSelf.card')), findsNothing);
  });

  testWidgets('a failed registration is retried with a new invite of the same device', (tester) async {
    final world = _World()..acceptFailures = 1;
    final (w, _) = await _start(tester, world);
    await _openConnectSelf(tester);
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(find.text('The action did not work.'), findsOneWidget);
    expect(w.t.requestsOf('profile.accept'), hasLength(1));
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('client.add'), hasLength(1));
    expect(w.t.requestsOf('device.add'), hasLength(1));
    expect(w.t.requestsOf('device.invite').single, {'device': 'd-self-1', 'ttl_sec': 3600});
    expect(w.t.requestsOf('profile.accept').last, {'link': 'kvn://i/SELFINVITE2'});
  });

  testWidgets('a device from an earlier try that never connected is reused, not a new person', (tester) async {
    final world = _World()..acceptFailures = 1;
    final (w, c) = await _start(tester, world);
    await _openConnectSelf(tester);
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(find.text('The action did not work.'), findsOneWidget);
    // The screen is left and opened again later.
    await _back(tester);
    expect(find.byKey(const Key('connectSelf.card')), findsOneWidget);
    await _openConnectSelf(tester);
    // Said: the device is known; no names to enter.
    expect(find.byKey(const Key('connectSelf.known')), findsOneWidget);
    expect(find.textContaining('“test” of “Me”'), findsOneWidget);
    expect(find.byKey(const Key('connectSelf.person')), findsNothing);
    expect(find.byKey(const Key('connectSelf.device')), findsNothing);
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('client.add'), hasLength(1));
    expect(w.t.requestsOf('device.add'), hasLength(1));
    expect(w.t.requestsOf('device.invite').single, {'device': 'd-self-1', 'ttl_sec': 3600});
    expect(w.clients, hasLength(1));
    expect(c.hasOwnAccess, isTrue);
  });

  testWidgets('a removed connection: the same device gets a new invite with reset', (tester) async {
    final (w, c) = await _start(tester);
    await _openConnectSelf(tester);
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(c.hasOwnAccess, isTrue);
    await c.removeAccess(c.accesses.single.id);
    await tester.pumpAndSettle();
    expect(c.canConnectSelf, isTrue);
    await _openConnectSelf(tester);
    expect(find.byKey(const Key('connectSelf.known')), findsOneWidget);
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('client.add'), hasLength(1));
    expect(w.t.requestsOf('device.add'), hasLength(1));
    expect(w.t.requestsOf('device.invite').single, {'device': 'd-self-1', 'ttl_sec': 3600, 'reset': true});
    expect(c.hasOwnAccess, isTrue);
  });

  testWidgets('the device was revoked, the person stays: a new device for that person', (tester) async {
    final (w, c) = await _start(tester);
    await _openConnectSelf(tester);
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    // The admin revoked the device; its connection was removed here.
    w.devices.clear();
    await c.removeAccess(c.accesses.single.id);
    await tester.pumpAndSettle();
    await _openConnectSelf(tester);
    expect(find.byKey(const Key('connectSelf.knownPerson')), findsOneWidget);
    expect(find.byKey(const Key('connectSelf.person')), findsNothing);
    expect(find.byKey(const Key('connectSelf.device')), findsOneWidget);
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('client.add'), hasLength(1));
    expect(w.t.requestsOf('device.add').last['client'], 'c-1');
    expect(w.clients, hasLength(1));
    expect(c.hasOwnAccess, isTrue);
  });

  testWidgets('a connection holding one of the network’s devices: nothing to add', (tester) async {
    // The network has a new ID since this device connected (another
    // admin device became the main one): the device is found by its ID.
    final world = _World(profile: otherProfile('0ld0c1u57e71d000', 'Family')..['device_id'] = 'd-mine');
    world.clients.add({'id': 'c-1', 'name': 'Kostya', 'status': 'active', 'devices': 1});
    world.devices.add({
      'id': 'd-mine',
      'name': 'laptop',
      'client_id': 'c-1',
      'client_name': 'Kostya',
      'type': 'app',
      'enrolled_at': '2026-12-01T10:00:00Z',
    });
    final (w, c) = await _start(tester, world);
    await _openConnectSelf(tester);
    expect(find.byKey(const Key('connectSelf.already')), findsOneWidget);
    expect(find.byKey(const Key('connectSelf.go')), findsNothing);
    expect(w.t.requestsOf('client.add'), isEmpty);
    expect(w.t.requestsOf('device.add'), isEmpty);
    // Remembered: the offer is gone.
    expect(c.ownAccess, isNotNull);
    expect(c.canConnectSelf, isFalse);
    await _back(tester);
    expect(find.byKey(const Key('connectSelf.card')), findsNothing);
  });

  testWidgets('a connection of another device of the network does not count', (tester) async {
    final world = _World(profile: otherProfile('c9', 'USA')..['device_id'] = 'd-elsewhere');
    world.clients.add({'id': 'c-1', 'name': 'bob', 'status': 'active', 'devices': 1});
    world.devices.add({'id': 'd-bob', 'name': 'phone', 'client_id': 'c-1', 'client_name': 'bob', 'type': 'app'});
    final (w, c) = await _start(tester, world);
    await _openConnectSelf(tester);
    expect(find.byKey(const Key('connectSelf.already')), findsNothing);
    expect(find.byKey(const Key('connectSelf.person')), findsOneWidget);
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('client.add').single, {'name': 'Me'});
    expect(w.t.requestsOf('device.invite'), isEmpty);
    expect(c.hasOwnAccess, isTrue);
  });

  test('the device made for this app is kept per network across restarts', () async {
    final dir = await Directory.systemTemp.createTemp('kvn-ui-');
    addTearDown(() => dir.delete(recursive: true));
    Future<AppController> open() async {
      final w = _World();
      w.t = FakeTransport(w.methods());
      w.acc.t = w.t;
      final c = AppController(
        core: KvnCore(w.t),
        platform: FakePlatform(settingsDir: dir.path),
      );
      await c.start();
      return c;
    }

    final first = await open();
    await first.setLocale(const Locale('ru'));
    await first.rememberSelfDevice(const SelfDevice(client: 'c-1', device: 'd-self-1'));
    final second = await open();
    expect(second.selfDevice?.client, 'c-1');
    expect(second.selfDevice?.device, 'd-self-1');
    expect(second.locale, const Locale('ru'));
  });

  testWidgets('through someone else’s network: no banner; the own network is added next to it, no question', (
    tester,
  ) async {
    final world = _World(profile: profileJson()); // cluster c1, "Family"
    world.clients.add({'id': 'c-1', 'name': 'bob', 'status': 'active', 'devices': 1});
    final (w, c) = await _start(tester, world);
    // The main screen names the network it connects through; nothing more.
    expect(find.byKey(const Key('connection.network')), findsOneWidget);
    expect(find.byKey(const Key('foreignAccess')), findsNothing);
    expect(find.textContaining('not your network'), findsNothing);
    await _openConnectSelf(tester);
    // Said: added next to it, nothing replaced.
    expect(find.byKey(const Key('connectSelf.foreign')), findsOneWidget);
    expect(find.textContaining('nothing is replaced'), findsOneWidget);
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(w.t.requestsOf('profile.accept').single, {'link': 'kvn://i/SELFINVITE'});
    expect(c.hasOwnAccess, isTrue);
    // Both connections are kept; the own one is in use.
    expect(c.accesses, hasLength(2));
    expect(c.accesses.where((a) => a.active).single.state!.clusterId, _ownId);
    expect(w.t.requestsOf('vpn.stop'), isEmpty);
  });

  testWidgets('with a connection through the own network already: no banner and no offer', (tester) async {
    final world = _World(profile: profileJson());
    world.acc.add(_ownProfile());
    world.clients.add({'id': 'c-1', 'name': 'Me', 'status': 'active', 'devices': 1});
    final (_, c) = await _start(tester, world);
    expect(c.canConnectSelf, isFalse);
    expect(find.byKey(const Key('foreignAccess')), findsNothing);
    await tester.tap(find.text('People'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('connectSelf.card')), findsNothing);
  });

  testWidgets('people: the offer also while connected through someone else’s network', (tester) async {
    final world = _World(profile: profileJson());
    world.clients.add({'id': 'c-1', 'name': 'bob', 'status': 'active', 'devices': 1});
    await _start(tester, world);
    await tester.tap(find.text('People'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('connectSelf.card')), findsOneWidget);
    expect(find.text('Connect this device to your network in one step.'), findsOneWidget);
  });

  testWidgets('adding while the VPN is on: stopped first, on again through the new connection', (tester) async {
    final world = _World(profile: profileJson())..vpn = 'running';
    world.clients.add({'id': 'c-1', 'name': 'bob', 'status': 'active', 'devices': 1});
    final (w, c) = await _start(tester, world);
    await _openConnectSelf(tester);
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    final order = [
      for (final call in w.t.calls)
        if (call.$1 == 'vpn.stop' || call.$1 == 'profile.accept' || call.$1 == 'vpn.start') call.$1,
    ];
    expect(order, ['vpn.stop', 'profile.accept', 'vpn.start']);
    expect(c.hasOwnAccess, isTrue);
    expect(c.vpn.state, 'running');
  });

  testWidgets('a failed add keeps the connection in use and turns the VPN on again', (tester) async {
    final world = _World(profile: profileJson())
      ..vpn = 'running'
      ..acceptFailures = 1;
    world.clients.add({'id': 'c-1', 'name': 'bob', 'status': 'active', 'devices': 1});
    final (w, c) = await _start(tester, world);
    await _openConnectSelf(tester);
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(find.text('The action did not work.'), findsOneWidget);
    expect(c.profile!.clusterId, 'c1');
    expect(c.hasOwnAccess, isFalse);
    expect(w.t.requestsOf('vpn.start'), hasLength(1));
    expect(c.vpn.state, 'running');
  });

  testWidgets('a connection that ended: the own network is added without a question', (tester) async {
    final world = _World(
      profile: profileJson(state: 'revoked', reason: 'device_revoked'),
    );
    final (w, _) = await _start(tester, world);
    expect(find.byKey(const Key('foreignAccess')), findsNothing);
    await _openConnectSelf(tester);
    await _tapKey(tester, 'connectSelf.go');
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(w.t.requestsOf('profile.accept'), hasLength(1));
  });

  testWidgets('an invitation is reachable from the main screen and settings, also when connected', (tester) async {
    final world = _World(profile: _ownProfile());
    world.clients.add({'id': 'c-1', 'name': 'Me', 'status': 'active', 'devices': 1});
    world.acc.acceptState = (_) => otherProfile('c9', 'USA');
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
    // Said: added next to the existing connection, which stays; no question.
    expect(find.byKey(const Key('invite.adds')), findsOneWidget);
    expect(find.textContaining('added next to the ones this device has (Family)'), findsOneWidget);
    await _tapKey(tester, 'invite.accept');
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(w.t.requestsOf('profile.accept').single, {'link': testInvite});
    expect(w.acc.ids, hasLength(2));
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
