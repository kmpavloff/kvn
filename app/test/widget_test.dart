import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/platform.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

/// Starts the app over fake core methods, in English.
Future<(FakeTransport, FakePlatform, AppController)> pumpApp(
  WidgetTester tester,
  Map<String, FakeMethod> methods, {
  FakePlatform? platform,
}) async {
  final t = FakeTransport({
    'vpn.state': (_) => {'state': 'stopped'},
    'core.version': (_) => {'version': '0.1.0-dev', 'xray_core': '26.11.9', 'xray_node': '26.11.9', 'api': 1},
    ...methods,
  });
  final p = platform ?? FakePlatform();
  final c = AppController(core: KvnCore(t), platform: p);
  await c.start();
  c.localeValue.value = const Locale('en');
  await tester.pumpWidget(KvnApp(controller: c));
  await tester.pumpAndSettle();
  return (t, p, c);
}

/// Scrolls a widget into view and taps it.
Future<void> tapKey(WidgetTester tester, String key) async {
  final f = find.byKey(Key(key));
  await tester.ensureVisible(f);
  await tester.pump();
  await tester.tap(f);
}

Map<String, Object?> notEnrolled(Map<String, dynamic> _) => throw FakeError('not_enrolled', 'no invite accepted');

void main() {
  group('first launch and invite', () {
    Map<String, FakeMethod> clientMethods(FakeTransport Function() t) => {
      'cluster.state': (_) => clusterJson(),
      'profile.state': notEnrolled,
      'profile.inspect': (r) => {
        'cluster_id': 'c1',
        'device_id': 'd-1',
        'expires_at': DateTime.now().add(const Duration(days: 3)).toUtc().toIso8601String(),
        'expired': false,
        'nodes': [
          {'address': '203.0.113.5', 'port': 443, 'sni': 'www.samsung.com'},
        ],
      },
      'profile.accept': (r) {
        t().emit('profile.changed', {'state': profileJson()});
        return profileJson();
      },
    };

    testWidgets('welcome → accept invite → client screen states', (tester) async {
      late FakeTransport transport;
      final (t, _, _) = await pumpApp(tester, clientMethods(() => transport));
      transport = t;

      expect(find.text('I have an invite'), findsOneWidget);
      expect(find.text('Set up my own server'), findsOneWidget);
      // A family member never sees admin screens.
      expect(find.text('Servers'), findsNothing);

      await tapKey(tester, 'welcome.invite');
      await tester.pumpAndSettle();
      // A pasted message with the link inside it.
      await tester.enterText(find.byKey(const Key('invite.link')), 'Hi! Your invite: $testInvite see you');
      await tapKey(tester, 'invite.continue');
      await tester.pumpAndSettle();
      expect(t.requestsOf('profile.inspect').single['link'], testInvite);
      expect(find.text('Connect this device?'), findsOneWidget);
      expect(find.text('203.0.113.5'), findsOneWidget);

      await tapKey(tester, 'invite.accept');
      await tester.pumpAndSettle();
      expect(t.requestsOf('profile.accept').single['link'], testInvite);
      expect(find.text('Access is on'), findsOneWidget);
      // The network in the title and as the row of the details (issue #16).
      expect(find.text('Family'), findsNWidgets(2));
      expect(find.text('Network'), findsOneWidget);
      expect(find.text('1.5 GB of 50 GB'), findsOneWidget);
      expect(find.text('Servers'), findsOneWidget); // the label of the servers row, not a tab
      expect(find.byType(NavigationRail), findsNothing);

      // The administrator pauses the person: the reason in plain words,
      // and nothing to connect.
      t.emit('profile.changed', {'state': profileJson(state: 'paused', reason: 'client_paused')});
      await tester.pumpAndSettle();
      expect(find.text('No access'), findsOneWidget);
      expect(find.text('The administrator has paused your access for now.'), findsOneWidget);
      expect(tester.widget<ButtonStyleButton>(find.byKey(const Key('connection.toggle'))).onPressed, isNull);

      t.emit('profile.changed', {
        'state': profileJson(state: 'over_quota', reason: 'quota_exceeded', used: 60000000000),
      });
      await tester.pumpAndSettle();
      expect(find.textContaining('traffic limit for this month is used up'), findsOneWidget);
    });

    testWidgets('refresh asks the node', (tester) async {
      late FakeTransport transport;
      final (t, _, _) = await pumpApp(tester, {
        'cluster.state': (_) => clusterJson(),
        'profile.state': (_) => profileJson(),
        'profile.refresh': (_) => profileJson(state: 'revoked', reason: 'device_revoked'),
      });
      transport = t;
      expect(find.text('Access is on'), findsOneWidget);
      await tapKey(tester, 'connection.refresh');
      await tester.pumpAndSettle();
      expect(transport.requestsOf('profile.refresh'), hasLength(1));
      expect(find.text('This device has been removed by the administrator.'), findsOneWidget);
    });

    testWidgets('access moved to another installation is said plainly', (tester) async {
      await pumpApp(tester, {
        'cluster.state': (_) => clusterJson(),
        'profile.state': (_) => profileJson(state: 'revoked', reason: 'device_reset'),
      });
      expect(find.textContaining('moved to another installation of the app'), findsOneWidget);
      expect(find.text('This device has been removed by the administrator.'), findsNothing);
    });

    testWidgets('damaged stored data: the app starts, says which and the way out', (tester) async {
      late FakeTransport transport;
      final methods = clientMethods(() => transport);
      methods['cluster.state'] = (_) => throw FakeError('storage_corrupt', 'admin: records.json is damaged');
      methods['profile.state'] = (_) => throw FakeError('storage_corrupt', 'client: the stored profile is damaged');
      final (t, _, app) = await pumpApp(tester, methods);
      transport = t;
      expect(app.phase, BootPhase.ready);
      expect(app.adminDataDamaged, isTrue);
      expect(app.profileDamaged, isTrue);
      expect(find.byKey(const Key('data.damaged.admin')), findsOneWidget);
      expect(find.byKey(const Key('data.damaged.profile')), findsOneWidget);
      // The ways out are on the same screen.
      expect(find.byKey(const Key('welcome.invite')), findsOneWidget);
      expect(find.byKey(const Key('welcome.recover')), findsOneWidget);

      // A new invite replaces the damaged profile.
      await tapKey(tester, 'welcome.invite');
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('invite.link')), testInvite);
      await tapKey(tester, 'invite.continue');
      await tester.pumpAndSettle();
      await tapKey(tester, 'invite.accept');
      await tester.pumpAndSettle();
      expect(app.profileDamaged, isFalse);
      expect(app.adminDataDamaged, isTrue);
    });

    testWidgets('other errors at start still fail the start', (tester) async {
      await pumpApp(tester, {
        'cluster.state': (_) => throw FakeError('storage', 'base_dir unusable'),
        'profile.state': notEnrolled,
      });
      expect(find.text('The app cannot use its data folder.'), findsOneWidget);
    });

    testWidgets('a used invite is explained', (tester) async {
      late FakeTransport transport;
      final methods = clientMethods(() => transport)
        ..['profile.accept'] = (_) => throw FakeError('invite_used', 'invite already used');
      final (t, _, _) = await pumpApp(tester, methods);
      transport = t;
      await tapKey(tester, 'welcome.invite');
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('invite.link')), testInvite);
      await tapKey(tester, 'invite.continue');
      await tester.pumpAndSettle();
      await tapKey(tester, 'invite.accept');
      await tester.pumpAndSettle();
      expect(find.text('This invite has already been used. Ask for a new one.'), findsOneWidget);
      expect(find.text('invite already used'), findsNothing); // technical detail stays folded
    });

    testWidgets('a kvn:// link from the system opens the invite', (tester) async {
      late FakeTransport transport;
      final platform = FakePlatform()..link = testInvite;
      final (t, _, _) = await pumpApp(tester, clientMethods(() => transport), platform: platform);
      transport = t;
      expect(find.text('Connect this device?'), findsOneWidget);
      expect(t.requestsOf('profile.inspect').single['link'], testInvite);
    });

    testWidgets('a link the platform also pushes as a route is harmless', (tester) async {
      late FakeTransport transport;
      final platform = FakePlatform();
      final (t, _, _) = await pumpApp(tester, clientMethods(() => transport), platform: platform);
      transport = t;
      // Android with deep linking on pushes the URL to the navigator as a
      // route; the app has no named routes and takes links from the
      // platform channel only.
      final message = const JSONMethodCodec().encodeMethodCall(
        const MethodCall('pushRouteInformation', {'location': testInvite, 'state': null}),
      );
      await tester.binding.defaultBinaryMessenger.handlePlatformMessage('flutter/navigation', message, (_) {});
      platform.openLink(testInvite);
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(find.text('Connect this device?'), findsOneWidget);
      expect(t.requestsOf('profile.inspect').single['link'], testInvite);
      // Nothing else was pushed: back leaves the invite for the start.
      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('welcome.invite')), findsOneWidget);
    });

    testWidgets('test proxy starts and shows counters', (tester) async {
      late FakeTransport transport;
      final (t, _, _) = await pumpApp(tester, {
        'cluster.state': (_) => clusterJson(),
        'profile.state': (_) => profileJson(),
        'vpn.start': (r) {
          transport.emit('vpn.state', {'state': 'running'});
          return {
            'state': 'running',
            'mode': 'proxy',
            'stats': {'uplink': 0, 'downlink': 0},
          };
        },
      });
      transport = t;
      await tapKey(tester, 'connection.toggle');
      await tester.pumpAndSettle();
      final req = t.requestsOf('vpn.start').single;
      expect(req['mode'], 'proxy');
      expect(req['socks_listen'], '127.0.0.1:10808');
      t.emit('vpn.stats', {'uplink': 2500, 'downlink': 3000000});
      await tester.pumpAndSettle();
      expect(find.text('↑ 2.5 KB   ↓ 3 MB'), findsOneWidget);
      expect(find.text('Stop proxy'), findsOneWidget);
      expect(find.text('Test mode'), findsOneWidget);
    });

    group('system VPN (Android)', () {
      Map<String, FakeMethod> methods() => {
        'cluster.state': (_) => clusterJson(),
        'profile.state': (_) => profileJson(),
      };

      testWidgets('connect starts the system VPN, not the proxy', (tester) async {
        final platform = FakePlatform(systemVpn: true);
        final (t, _, c) = await pumpApp(tester, methods(), platform: platform);
        expect(find.text('Test mode'), findsNothing);
        expect(find.textContaining('the system asks you to allow the VPN'), findsOneWidget);
        await tapKey(tester, 'connection.toggle');
        await tester.pumpAndSettle();
        expect(platform.vpnConnects, 1);
        expect(t.requestsOf('vpn.start'), isEmpty);
        expect(c.vpn.mode, 'tun');
        expect(find.text('Disconnect'), findsOneWidget);
        expect(find.text('SOCKS5'), findsNothing);
        expect(find.textContaining('all traffic of this device goes through the server'), findsOneWidget);
        t.emit('vpn.stats', {'uplink': 1000, 'downlink': 2000000});
        await tester.pumpAndSettle();
        expect(find.text('↑ 1 KB   ↓ 2 MB'), findsOneWidget);

        await tapKey(tester, 'connection.toggle');
        await tester.pumpAndSettle();
        expect(platform.vpnDisconnects, 1);
        expect(t.requestsOf('vpn.stop'), isEmpty);
        expect(
          find.descendant(of: find.byKey(const Key('connection.toggle')), matching: find.text('Connect')),
          findsOneWidget,
        );
      });

      testWidgets('a denied permission is explained', (tester) async {
        final platform = FakePlatform(systemVpn: true)
          ..onVpnConnect = () =>
              '{"error":{"code":"vpn_permission_denied","message":"the user did not allow the VPN"}}';
        final (_, _, c) = await pumpApp(tester, methods(), platform: platform);
        await tapKey(tester, 'connection.toggle');
        await tester.pumpAndSettle();
        expect(find.text('The system did not allow the VPN. Press Connect again and allow it.'), findsOneWidget);
        expect(c.vpn.state, 'stopped');
        expect(
          find.descendant(of: find.byKey(const Key('connection.toggle')), matching: find.text('Connect')),
          findsOneWidget,
        );
      });

      testWidgets('no access at connect shows the reason', (tester) async {
        late FakeTransport transport;
        final platform = FakePlatform(systemVpn: true)
          ..onVpnConnect = () {
            // The service re-checked with the node: paused.
            transport.emit('profile.changed', {'state': profileJson(state: 'paused', reason: 'client_paused')});
            return '{"error":{"code":"access_denied","message":"access is paused"}}';
          };
        final (t, _, _) = await pumpApp(tester, methods(), platform: platform);
        transport = t;
        await tapKey(tester, 'connection.toggle');
        await tester.pumpAndSettle();
        expect(find.text('Cannot connect: there is no access now (the reason is above).'), findsOneWidget);
        expect(find.text('The administrator has paused your access for now.'), findsOneWidget);
      });

      testWidgets('access lost while connected: off, with the reason', (tester) async {
        final platform = FakePlatform(systemVpn: true);
        final (t, _, c) = await pumpApp(tester, methods(), platform: platform);
        await tapKey(tester, 'connection.toggle');
        await tester.pumpAndSettle();
        expect(find.text('Disconnect'), findsOneWidget);
        // The service learns from the node that access is paused and stops.
        t.emit('profile.changed', {'state': profileJson(state: 'paused', reason: 'client_paused')});
        t.emit('vpn.state', {'state': 'stopping'});
        t.emit('vpn.state', {'state': 'stopped'});
        platform.notice(const VpnNotice('access_lost', state: 'paused', reason: 'client_paused'));
        await tester.pumpAndSettle();
        expect(c.vpn.state, 'stopped');
        expect(find.text('No access'), findsOneWidget);
        expect(find.text('The administrator has paused your access for now.'), findsOneWidget);
        expect(find.text('The VPN was turned off: there is no access (the reason is above).'), findsOneWidget);
        expect(find.text('Disconnect'), findsNothing);
      });

      testWidgets('no connection to the server is shown, and clears when it answers', (tester) async {
        final platform = FakePlatform(systemVpn: true);
        final (t, _, c) = await pumpApp(tester, methods(), platform: platform);
        await tapKey(tester, 'connection.toggle');
        await tester.pumpAndSettle();
        t.emit('vpn.state', {'state': 'running'});
        t.emit('vpn.link', {'state': 'up'});
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('connection.nolink')), findsNothing);
        // The core's probe found the node silent: still on, but said.
        t.emit('vpn.link', {'state': 'down'});
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('connection.nolink')), findsOneWidget);
        expect(find.textContaining('the server does not answer'), findsOneWidget);
        expect(find.text('Disconnect'), findsOneWidget);
        expect(c.vpn.state, 'running');
        // Checking does not hide it before the answer; up does.
        t.emit('vpn.link', {'state': 'checking'});
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('connection.nolink')), findsNothing);
        expect(find.textContaining('checking the server', findRichText: true), findsOneWidget);
        expect(find.text('Disconnect'), findsOneWidget);
        t.emit('vpn.link', {'state': 'down'});
        t.emit('vpn.link', {'state': 'up'});
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('connection.nolink')), findsNothing);
        expect(find.textContaining('checking the server', findRichText: true), findsNothing);
        expect(find.textContaining('all traffic of this device goes through the server'), findsOneWidget);
        // Stopping forgets the link state.
        t.emit('vpn.link', {'state': 'down'});
        t.emit('vpn.state', {'state': 'stopped'});
        await tester.pumpAndSettle();
        expect(c.vpn.link, '');
        expect(find.byKey(const Key('connection.nolink')), findsNothing);
      });

      testWidgets('a tunnel restored without the UI shows its state when the app opens', (tester) async {
        final platform = FakePlatform(systemVpn: true);
        final (t, _, c) = await pumpApp(tester, {
          ...methods(),
          'vpn.state': (_) => {'state': 'running', 'mode': 'tun', 'source': 'enrolled', 'link': 'up'},
          'vpn.check': (_) => {'state': 'running', 'mode': 'tun', 'source': 'enrolled', 'link': 'down'},
          'vpn.monitor': (_) => {'state': 'running', 'mode': 'tun'},
        }, platform: platform);
        // The core watches the link closely while the UI is visible, and
        // the app asked for a fresh check at once.
        expect(t.requestsOf('vpn.monitor').map((r) => r['foreground']), [true]);
        expect(t.requestsOf('vpn.check'), hasLength(1));
        expect(c.vpn.state, 'running');
        expect(c.vpn.link, 'down');
        expect(find.text('Disconnect'), findsOneWidget);
        expect(find.byKey(const Key('connection.nolink')), findsOneWidget);
      });

      testWidgets('the core is told when the UI goes to the background and back', (tester) async {
        final platform = FakePlatform(systemVpn: true);
        final (t, _, _) = await pumpApp(tester, {
          ...methods(),
          'vpn.state': (_) => {'state': 'running', 'mode': 'tun', 'link': 'up'},
          'vpn.check': (_) => {'state': 'running', 'mode': 'tun', 'link': 'up'},
          'vpn.monitor': (_) => {},
        }, platform: platform);
        for (final s in [AppLifecycleState.inactive, AppLifecycleState.hidden, AppLifecycleState.paused]) {
          tester.binding.handleAppLifecycleStateChanged(s);
        }
        await tester.pump();
        expect(t.requestsOf('vpn.monitor').map((r) => r['foreground']), [true, false]);
        expect(t.requestsOf('vpn.check'), hasLength(1));
        for (final s in [AppLifecycleState.hidden, AppLifecycleState.inactive, AppLifecycleState.resumed]) {
          tester.binding.handleAppLifecycleStateChanged(s);
        }
        await tester.pump();
        expect(t.requestsOf('vpn.monitor').map((r) => r['foreground']), [true, false, true]);
        expect(t.requestsOf('vpn.check'), hasLength(2));
      });

      testWidgets('revoked by the system is said plainly', (tester) async {
        final platform = FakePlatform(systemVpn: true);
        final (t, _, _) = await pumpApp(tester, methods(), platform: platform);
        await tapKey(tester, 'connection.toggle');
        await tester.pumpAndSettle();
        t.emit('vpn.state', {'state': 'stopped'});
        platform.notice(const VpnNotice('vpn_revoked'));
        await tester.pumpAndSettle();
        expect(find.textContaining('another VPN took over'), findsOneWidget);
        // The next connect clears the notice.
        await tapKey(tester, 'connection.toggle');
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('connection.notice')), findsNothing);
      });
    });

    group('system VPN (macOS: engine in the extension)', () {
      Map<String, FakeMethod> methods() => {
        'cluster.state': (_) => clusterJson(),
        'profile.state': (_) => profileJson(),
        'vpn.state': (_) => {'state': 'stopped'},
      };

      testWidgets('a tunnel that is already on shows as on at start', (tester) async {
        final platform = FakePlatform(systemVpn: true)
          ..vpnStateResponse = '{"result":{"state":"running","mode":"tun","stats":{"uplink":10,"downlink":2000}}}';
        final (t, _, c) = await pumpApp(tester, methods(), platform: platform);
        expect(c.vpn.state, 'running');
        // The app's core does not run this engine: its link is not asked
        // for; it is told the UI is visible (lists by URL, docs/M5.md 17.9).
        expect(t.requestsOf('vpn.check'), isEmpty);
        expect(find.text('Disconnect'), findsOneWidget);
        expect(find.text('Test mode'), findsNothing);
      });

      testWidgets('state and counters come from the platform, not the core', (tester) async {
        final platform = FakePlatform(systemVpn: true)
          ..vpnStateResponse = '{"result":{"state":"stopped","mode":"tun"}}';
        final (t, _, c) = await pumpApp(tester, methods(), platform: platform);
        await tapKey(tester, 'connection.toggle');
        await tester.pumpAndSettle();
        expect(platform.vpnConnects, 1);
        expect(t.requestsOf('vpn.start'), isEmpty);
        platform.status({
          'state': 'running',
          'mode': 'tun',
          'stats': {'uplink': 1000, 'downlink': 5000000},
        });
        await tester.pumpAndSettle();
        expect(find.text('↑ 1 KB   ↓ 5 MB'), findsOneWidget);
        expect(find.byKey(const Key('connection.warning')), findsNothing);

        // Another VPN's routes win: said, the VPN stays on.
        platform.status({'state': 'running', 'mode': 'tun', 'warning': 'routes_overridden'});
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('connection.warning')), findsOneWidget);
        expect(find.textContaining('Not all traffic goes through the VPN'), findsOneWidget);
        expect(c.vpn.state, 'running');

        // Turned off in the system settings: the platform says so.
        platform.status({'state': 'stopping', 'mode': 'tun'});
        platform.status({'state': 'stopped', 'mode': 'tun'});
        platform.notice(const VpnNotice('vpn_revoked'));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('connection.warning')), findsNothing);
        expect(find.textContaining('turned off in the system settings'), findsOneWidget);
        expect(
          find.descendant(of: find.byKey(const Key('connection.toggle')), matching: find.text('Connect')),
          findsOneWidget,
        );
      });

      testWidgets('the extension failing is not called a revocation', (tester) async {
        final platform = FakePlatform(systemVpn: true)
          ..vpnStateResponse = '{"result":{"state":"running","mode":"tun"}}';
        await pumpApp(tester, methods(), platform: platform);
        platform.status({'state': 'stopped', 'mode': 'tun'});
        platform.notice(const VpnNotice('vpn_failed'));
        await tester.pumpAndSettle();
        expect(find.text('The VPN stopped because of an error.'), findsOneWidget);
      });

      testWidgets('status pushes are ignored in test mode (no usable extension)', (tester) async {
        final platform = FakePlatform();
        final (_, _, c) = await pumpApp(tester, methods(), platform: platform);
        expect(find.text('Test mode'), findsOneWidget);
        expect(find.textContaining('not signed for the VPN module'), findsOneWidget);
        platform.status({'state': 'running', 'mode': 'tun'});
        await tester.pumpAndSettle();
        expect(c.vpn.state, 'stopped');
      });
    });
  });

  testWidgets('an admin who accepts an invite lands on the connection screen', (tester) async {
    late FakeTransport transport;
    final (t, _, _) = await pumpApp(tester, {
      'cluster.state': (_) => clusterJson(initialized: true, servers: 1),
      'profile.state': notEnrolled,
      'client.list': (_) => {'clients': []},
      'server.list': (_) => {'servers': []},
      'profile.inspect': (_) => {
        'cluster_id': 'c1',
        'device_id': 'd-1',
        'expires_at': DateTime.now().add(const Duration(days: 1)).toUtc().toIso8601String(),
        'expired': false,
        'nodes': [
          {'address': '203.0.113.5', 'port': 443, 'sni': 'x'},
        ],
      },
      'profile.accept': (_) {
        transport.emit('profile.changed', {'state': profileJson()});
        return profileJson();
      },
    });
    transport = t;
    await tester.tap(find.text('Settings'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('I have an invite'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('I have an invite'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('invite.link')), testInvite);
    await tapKey(tester, 'invite.continue');
    await tester.pumpAndSettle();
    await tapKey(tester, 'invite.accept');
    await tester.pumpAndSettle();
    expect(find.text('Access is on'), findsOneWidget);
    expect(find.text('Connection'), findsOneWidget); // the new tab, selected
  });

  group('add server wizard', () {
    Map<String, FakeMethod> adminMethods() => {
      'cluster.state': (_) => clusterJson(initialized: true),
      'profile.state': notEnrolled,
      'client.list': (_) => {'clients': []},
      'server.list': (_) => {'servers': []},
      'server.add': (r) => {'operation_id': r['operation_id']},
    };

    // A network without a server is an unfinished setup: the start screen
    // stays, and setting up continues with the server (issue #16).
    Future<String> startSetup(WidgetTester tester, FakeTransport t) async {
      expect(find.text('Servers'), findsNothing);
      expect(find.text('Continue setting up my server'), findsOneWidget);
      await tapKey(tester, 'welcome.setup');
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('server.host')), '203.0.113.5');
      await tester.enterText(find.byKey(const Key('server.password')), 'hunter2-secret');
      await tapKey(tester, 'server.start');
      await tester.pump();
      await tester.pump();
      return t.requestsOf('server.add').single['operation_id'] as String;
    }

    void step(FakeTransport t, String id, String step, String status, [String message = '']) =>
        t.emit('operation.progress', {
          'operation_id': id,
          'step': {'step': step, 'title': step, 'status': status, 'message': message},
        });

    testWidgets('steps live, host key, failure, retry without the password', (tester) async {
      final (t, _, _) = await pumpApp(tester, adminMethods());
      final id = await startSetup(tester, t);
      final req = t.requestsOf('server.add').single;
      expect(req['host'], '203.0.113.5');
      expect(req['user'], 'root');
      expect(req['port'], 22);
      expect(req['password'], 'hunter2-secret');

      t.emit('operation.started', {'operation_id': id, 'method': 'server.add'});
      step(t, id, 'connect', 'running');
      t.emit('operation.progress', {'operation_id': id, 'log': 'trusting host key SHA256:AbCdEf0123 on first use'});
      step(t, id, 'connect', 'done', 'connected as root');
      step(t, id, 'root-access', 'done');
      step(t, id, 'os', 'done', 'Debian GNU/Linux 12 (bookworm), amd64');
      step(t, id, 'packages', 'running');
      await tester.pump(const Duration(milliseconds: 100));
      expect(find.text('Setting up the server'), findsOneWidget);
      expect(find.text('Connecting to the server'), findsOneWidget);
      expect(find.text('connected as root'), findsOneWidget);
      expect(find.text('Debian GNU/Linux 12 (bookworm), amd64'), findsOneWidget);
      expect(find.textContaining('SHA256:AbCdEf0123'), findsOneWidget);
      expect(find.text('hunter2-secret'), findsNothing);

      t.emit('operation.failed', {
        'operation_id': id,
        'method': 'server.add',
        'error': {'code': 'ssh_auth_failed', 'message': 'ssh: handshake failed'},
      });
      await tester.pumpAndSettle();
      expect(find.text('The server did not accept the user name, password or key.'), findsOneWidget);

      await tapKey(tester, 'server.retry');
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<TextField>(
              find.descendant(of: find.byKey(const Key('server.host')), matching: find.byType(TextField)),
            )
            .controller!
            .text,
        '203.0.113.5',
      );
      expect(
        tester
            .widget<TextField>(
              find.descendant(of: find.byKey(const Key('server.password')), matching: find.byType(TextField)),
            )
            .controller!
            .text,
        isEmpty,
      );
    });

    testWidgets('encrypted key: passphrase field, wrong passphrase, retry keeps the key', (tester) async {
      final methods = adminMethods()
        ..['server.add'] = (r) {
          if (r['identity_passphrase'] == null) {
            throw FakeError(
              'identity_passphrase_needed',
              'the identity_pem key of 203.0.113.5 is protected by a passphrase',
            );
          }
          if (r['identity_passphrase'] != 'right-phrase') {
            throw FakeError(
              'identity_passphrase_wrong',
              'identity_passphrase does not open the identity_pem key of 203.0.113.5',
            );
          }
          return {'operation_id': r['operation_id']};
        };
      final (t, _, _) = await pumpApp(tester, methods);
      await tapKey(tester, 'welcome.setup');
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('server.host')), '203.0.113.5');
      await tester.tap(find.text('SSH key'));
      await tester.pumpAndSettle();
      final passphrase = find.byKey(const Key('server.passphrase'));
      String text(String key) => tester
          .widget<TextField>(find.descendant(of: find.byKey(Key(key)), matching: find.byType(TextField)))
          .controller!
          .text;

      // A plain key needs no passphrase; an encrypted one shows the field.
      expect(passphrase, findsNothing);
      await tester.enterText(find.byKey(const Key('server.key')), testOpenSshKey('none'));
      await tester.pump();
      expect(passphrase, findsNothing);
      final key = testOpenSshKey('aes256-ctr');
      await tester.enterText(find.byKey(const Key('server.key')), key);
      await tester.pump();
      expect(passphrase, findsOneWidget);

      // Required before anything is sent.
      await tapKey(tester, 'server.start');
      await tester.pump();
      expect(find.text('Required'), findsOneWidget);
      expect(t.requestsOf('server.add'), isEmpty);

      // A wrong one: back to the form with the key, the passphrase empty.
      await tester.enterText(passphrase, 'wrong-phrase');
      await tapKey(tester, 'server.start');
      await tester.pumpAndSettle();
      final first = t.requestsOf('server.add').single;
      expect(first['identity_pem'], '$key\n');
      expect(first['identity_passphrase'], 'wrong-phrase');
      expect(first.containsKey('password'), isFalse);
      expect(find.text('Wrong passphrase. Check it and try again.'), findsOneWidget);
      expect(text('server.key'), key);
      expect(text('server.passphrase'), isEmpty);
      expect(find.text('wrong-phrase'), findsNothing);
      expect(find.text('Setting up the server'), findsNothing);

      // Typing clears the error; the right one starts the setup.
      await tester.enterText(passphrase, 'right-phrase');
      await tester.pumpAndSettle();
      expect(find.text('Wrong passphrase. Check it and try again.'), findsNothing);
      await tapKey(tester, 'server.start');
      await tester.pump();
      await tester.pump();
      final second = t.requestsOf('server.add').last;
      expect(t.requestsOf('server.add'), hasLength(2));
      expect(second['identity_pem'], '$key\n');
      expect(second['identity_passphrase'], 'right-phrase');
      expect(find.text('Setting up the server'), findsOneWidget);
      expect(find.text('right-phrase'), findsNothing);
    });

    testWidgets('the core asks for a passphrase the form did not expect', (tester) async {
      final methods = adminMethods()
        ..['server.add'] = (r) => r['identity_passphrase'] == null
            ? throw FakeError('identity_passphrase_needed', 'the identity_pem key is protected by a passphrase')
            : {'operation_id': r['operation_id']};
      final (t, _, _) = await pumpApp(tester, methods);
      await tapKey(tester, 'welcome.setup');
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('server.host')), '203.0.113.5');
      await tester.tap(find.text('SSH key'));
      await tester.pumpAndSettle();
      // A key the form cannot look into.
      const odd = '-----BEGIN OPENSSH PRIVATE KEY-----\nb2RkCg==\n-----END OPENSSH PRIVATE KEY-----';
      await tester.enterText(find.byKey(const Key('server.key')), odd);
      await tester.pump();
      expect(find.byKey(const Key('server.passphrase')), findsNothing);
      await tapKey(tester, 'server.start');
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('server.passphrase')), findsOneWidget);
      expect(find.text('The key is protected by a passphrase. Enter it.'), findsOneWidget);
      await tester.enterText(find.byKey(const Key('server.passphrase')), 'phrase');
      await tapKey(tester, 'server.start');
      await tester.pump();
      await tester.pump();
      expect(t.requestsOf('server.add').last['identity_passphrase'], 'phrase');
      expect(t.requestsOf('server.add').last['identity_pem'], '$odd\n');
      expect(find.text('Setting up the server'), findsOneWidget);
    });

    testWidgets('success', (tester) async {
      var servers = 0;
      final methods = adminMethods()..['cluster.state'] = (_) => clusterJson(initialized: true, servers: servers);
      final (t, _, c) = await pumpApp(tester, methods);
      final id = await startSetup(tester, t);
      step(t, id, 'self-check', 'done', 'ok');
      servers = 1;
      t.emit('operation.done', {
        'operation_id': id,
        'method': 'server.add',
        'result': {
          'name': '203.0.113.5',
          'os': 'Debian GNU/Linux 12',
          'arch': 'amd64',
          'existing': false,
          'warnings': [],
          'host_key': 'SHA256:x',
        },
      });
      await tester.pumpAndSettle();
      expect(find.text('The server is ready'), findsOneWidget);
      expect(c.cluster!.servers, 1);
      // The first server: this device may use it at once.
      expect(find.byKey(const Key('server.connectSelf')), findsOneWidget);
      await tapKey(tester, 'server.done');
      await tester.pumpAndSettle();
      // A network with a server: the admin role shows now.
      expect(find.text('Servers'), findsOneWidget);
      expect(find.byKey(const Key('connectSelf.card')), findsOneWidget);
    });

    testWidgets('cancel', (tester) async {
      late FakeTransport transport;
      final methods = adminMethods()
        ..['operation.cancel'] = (r) {
          transport.emit('operation.failed', {
            'operation_id': r['operation_id'],
            'method': 'server.add',
            'error': {'code': 'cancelled', 'message': 'cancelled'},
          });
          return {'operation_id': r['operation_id'], 'cancelling': true};
        };
      final (t, _, _) = await pumpApp(tester, methods);
      transport = t;
      final id = await startSetup(tester, t);
      step(t, id, 'connect', 'running');
      await tester.pump(const Duration(milliseconds: 100));
      await tapKey(tester, 'server.cancel');
      await tester.pump(const Duration(milliseconds: 300));
      expect(find.text('Stop the setup?'), findsOneWidget);
      await tester.tap(find.text('Stop'));
      await tester.pumpAndSettle();
      expect(t.requestsOf('operation.cancel').single['operation_id'], id);
      expect(find.text('Stopped.'), findsOneWidget);
    });
  });

  group('people', () {
    testWidgets('list, card, pause, resume, new device invite', (tester) async {
      var status = 'active';
      Map<String, Object?> alice() => {
        'id': 'c-1',
        'name': 'alice',
        'status': status,
        'devices': 1,
        'max_devices': 3,
        'quota_bytes': 50000000000,
        'expires_at': null,
        'policy_missing': false,
        'used_bytes': 1200000000,
        'period': '2026-12',
      };
      final (t, p, _) = await pumpApp(tester, {
        'cluster.state': (_) => clusterJson(initialized: true, servers: 1),
        'profile.state': notEnrolled,
        'client.list': (_) => {
          'clients': [alice()],
        },
        'device.list': (_) => {
          'devices': [
            {
              'id': 'd-1',
              'name': 'phone',
              'client_id': 'c-1',
              'client_name': 'alice',
              'type': 'app',
              'created_at': '2026-12-01T00:00:00Z',
              'enrolled_at': '2026-12-02T00:00:00Z',
              'enroll_conflict': true,
              'allowed': status == 'active',
              'block_reason': status == 'active' ? '' : 'client paused',
            },
          ],
        },
        'usage.list': (_) => {
          'period': '2026-12',
          'rows': [
            {'client_id': 'c-1', 'device_id': 'd-1', 'node': 'vps1', 'up': 200000000, 'down': 1000000000},
          ],
        },
        'client.pause': (_) {
          status = 'paused';
          return {'id': 'c-1', 'name': 'alice', 'status': 'paused'};
        },
        'client.resume': (_) {
          status = 'active';
          return {'id': 'c-1', 'name': 'alice', 'status': 'active'};
        },
        'device.add': (r) => {
          'device_id': 'd-2',
          'name': r['name'],
          'client_id': 'c-1',
          'client': 'alice',
          'type': 'app',
          'links': [],
          'invite': {'device_id': 'd-2', 'link': testInvite, 'expires_at': '2026-12-17T10:00:00Z'},
        },
      });

      expect(find.text('alice'), findsOneWidget);
      expect(find.text('1 device · 1.2 GB of 50 GB'), findsOneWidget);
      await tapKey(tester, 'client.alice');
      await tester.pumpAndSettle();
      expect(find.textContaining('1.2 GB this month'), findsOneWidget);
      // The invite was used by two installations: a quiet mark.
      expect(find.textContaining('link used twice'), findsOneWidget);

      await tapKey(tester, 'client.pause');
      await tester.pumpAndSettle();
      expect(find.text('Pause access for alice?'), findsOneWidget);
      await tester.tap(find.descendant(of: find.byType(AlertDialog), matching: find.text('Pause')));
      await tester.pumpAndSettle();
      expect(t.requestsOf('client.pause').single['client'], 'c-1');
      expect(
        find.descendant(of: find.byKey(const Key('client.status')), matching: find.text('Paused')),
        findsOneWidget,
      );
      expect(find.textContaining('access paused'), findsOneWidget); // the device line
      await tapKey(tester, 'client.resume');
      await tester.pumpAndSettle();
      expect(
        find.descendant(of: find.byKey(const Key('client.status')), matching: find.text('Active')),
        findsOneWidget,
      );

      await tapKey(tester, 'device.add');
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('device.name')), 'laptop');
      await tapKey(tester, 'device.create');
      await tester.pumpAndSettle();
      final req = t.requestsOf('device.add').single;
      expect(req, containsPair('invite', true));
      expect(req, containsPair('type', 'app'));
      expect(req, containsPair('invite_ttl_sec', 72 * 3600));
      expect(find.byKey(const Key('invite.qr')), findsOneWidget);
      expect(find.text(testInvite), findsOneWidget);
      await tapKey(tester, 'invite.share');
      await tester.pump();
      expect(p.shared.single, contains(testInvite));
    });

    testWidgets('a new invite for an enrolled device is a confirmed reset', (tester) async {
      final (t, _, _) = await pumpApp(tester, {
        'cluster.state': (_) => clusterJson(initialized: true, servers: 1),
        'profile.state': notEnrolled,
        'client.list': (_) => {
          'clients': [
            {'id': 'c-1', 'name': 'alice', 'status': 'active', 'devices': 1, 'used_bytes': 0, 'period': '2026-12'},
          ],
        },
        'device.list': (_) => {
          'devices': [
            {
              'id': 'd-1',
              'name': 'phone',
              'client_id': 'c-1',
              'type': 'app',
              'created_at': '2026-12-01T00:00:00Z',
              'enrolled_at': '2026-12-02T00:00:00Z',
              'allowed': true,
            },
          ],
        },
        'usage.list': (_) => {'period': '2026-12', 'rows': []},
        'device.invite': (r) => {
          'device_id': 'd-1',
          'link': testInvite,
          'expires_at': '2026-12-17T10:00:00Z',
          'replaced': true,
          'reset': true,
        },
      });
      await tapKey(tester, 'client.alice');
      await tester.pumpAndSettle();
      Future<void> openReset() async {
        await tapKey(tester, 'device.phone.menu');
        await tester.pumpAndSettle();
        await tapKey(tester, 'device.phone.reset');
        await tester.pumpAndSettle();
      }

      await openReset();
      expect(find.text('New invite for phone?'), findsOneWidget);
      expect(find.textContaining('stops working at once'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(t.requestsOf('device.invite'), isEmpty);

      await openReset();
      await tester.tap(find.descendant(of: find.byType(AlertDialog), matching: find.text('Create invite')));
      await tester.pumpAndSettle();
      final req = t.requestsOf('device.invite').single;
      expect(req, containsPair('device', 'd-1'));
      expect(req, containsPair('reset', true));
      expect(find.text(testInvite), findsOneWidget);
    });

    testWidgets('revoke is confirmed as destructive', (tester) async {
      final (t, _, _) = await pumpApp(tester, {
        'cluster.state': (_) => clusterJson(initialized: true, servers: 1),
        'profile.state': notEnrolled,
        'client.list': (_) => {
          'clients': [
            {'id': 'c-1', 'name': 'bob', 'status': 'active', 'devices': 0, 'used_bytes': 0, 'period': '2026-12'},
          ],
        },
        'device.list': (_) => {'devices': []},
        'usage.list': (_) => throw FakeError('server_unreachable', 'no server answered'),
        'client.revoke': (_) => {'id': 'c-1', 'name': 'bob', 'status': 'revoked'},
      });
      await tapKey(tester, 'client.bob');
      await tester.pumpAndSettle();
      expect(find.text('No devices yet. Add one to get an invite.'), findsOneWidget);
      await tapKey(tester, 'client.revoke');
      await tester.pumpAndSettle();
      expect(find.text('Turn off bob for good?'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(t.requestsOf('client.revoke'), isEmpty);
    });
  });

  group('app language and the platform', () {
    Map<String, FakeMethod> methods() => {
      'vpn.state': (_) => {'state': 'stopped'},
      'cluster.state': (_) => clusterJson(),
      'profile.state': notEnrolled,
    };

    testWidgets("a platform that keeps no language is told the app's", (tester) async {
      final p = FakePlatform();
      final c = AppController(core: KvnCore(FakeTransport(methods())), platform: p);
      await c.start();
      expect(p.languageSets, ['']); // as in the system
      await c.setLocale(const Locale('ru'));
      expect(p.languageSets, ['', 'ru']);
      c.dispose();
    });

    testWidgets("the platform's language wins, also when the system settings change it", (tester) async {
      final p = FakePlatform()..nativeLanguage = 'ru';
      final c = AppController(core: KvnCore(FakeTransport(methods())), platform: p);
      await c.start();
      expect(c.locale, const Locale('ru'));
      expect(p.languageSets, isEmpty);
      await c.setLocale(const Locale('en'));
      expect(p.nativeLanguage, 'en');
      await c.setLocale(null);
      expect(p.nativeLanguage, '');
      // Android 13+: Settings → Apps → kvn → Language.
      p.nativeLanguage = 'ru-RU';
      c.didChangeLocales(null);
      await tester.pump();
      expect(c.locale, const Locale('ru'));
      p.nativeLanguage = '';
      c.didChangeLocales(null);
      await tester.pump();
      expect(c.locale, isNull);
      c.dispose();
    });
  });
}
