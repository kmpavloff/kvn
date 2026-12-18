// Split tunnelling by app (Android, docs/M5.md 3.2, 10.1, 11; step M5.2):
// the row on "What goes through the VPN" (Android only), the screen with
// the mode, the searchable list (selected first), apply with the reconnect
// warning, "only" without apps, the lockdown warning, selected apps that
// are not installed, a damaged setting, leaving with unapplied changes,
// the status line and the row summary, the controller following
// routing.apps_changed, and diagnostics without packages.
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/l10n/app_localizations.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:kvn_app/ui/messages.dart';
import 'package:kvn_app/ui/settings.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

class _World {
  _World({FakeApps? apps}) : apps = apps ?? FakeApps();

  final FakeApps apps;
  final routing = FakeRouting();
  final acc = FakeAccesses(states: [profileJson()]);
  String vpn = 'stopped';
  late FakeTransport t;

  Map<String, FakeMethod> methods() => {
    ...acc.methods(),
    ...routing.methods(),
    ...apps.methods(),
    'cluster.state': (_) => clusterJson(),
    'vpn.state': (_) => {'state': vpn},
    'vpn.stop': (_) {
      vpn = 'stopped';
      return {'state': vpn};
    },
    'vpn.servers': (_) => {'servers': [], 'pinned': ''},
    'core.version': (_) => {'version': '0.1.0-dev', 'xray_core': '26.11.9', 'xray_node': '26.11.9', 'api': 1},
    'operation.list': (_) => {'operations': []},
  };
}

Future<(_World, AppController, FakePlatform)> _start(WidgetTester tester, _World w, {FakePlatform? platform}) async {
  // Tall enough for the whole list (rows are built lazily).
  tester.view.physicalSize = const Size(800, 2400);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  w.t = FakeTransport(w.methods());
  w.acc.t = w.t;
  w.routing.t = w.t;
  w.apps.t = w.t;
  final p = platform ?? FakePlatform(systemVpn: true, platformName: 'android');
  p.onVpnConnect = () {
    w.vpn = 'running';
    return '{"result":{"state":"running","mode":"tun"}}';
  };
  final c = AppController(core: KvnCore(w.t), platform: p);
  await c.start();
  c.localeValue.value = const Locale('en');
  await tester.pumpWidget(KvnApp(controller: c));
  await tester.pumpAndSettle();
  return (w, c, p);
}

Future<void> _tap(WidgetTester tester, String key) async {
  final f = find.byKey(Key(key));
  await tester.ensureVisible(f);
  await tester.pump();
  await tester.tap(f);
  await tester.pumpAndSettle();
}

Future<void> _openApps(WidgetTester tester, {bool damaged = false}) async {
  await _tap(tester, 'connection.routing');
  await _tap(tester, 'routing.apps');
  expect(find.text('For all networks on this phone.'), damaged ? findsNothing : findsOneWidget);
}

/// The packages of the app rows in screen order.
List<String> _rows(WidgetTester tester) => [
  for (final w in tester.widgetList<CheckboxListTile>(find.byType(CheckboxListTile)))
    (w.key! as ValueKey<String>).value.substring('apps.app.'.length),
];

void main() {
  testWidgets('the row on Android only, with the mode for the whole phone', (tester) async {
    await _start(tester, _World());
    await _tap(tester, 'connection.routing');
    expect(find.text('For all networks on this phone · all through the VPN'), findsOneWidget);
  });

  testWidgets('no apps row off Android', (tester) async {
    final w = _World();
    final (_, app, _) = await _start(tester, w, platform: FakePlatform());
    expect(app.appsOffered, isFalse);
    await _tap(tester, 'connection.routing');
    expect(find.byKey(const Key('routing.apps')), findsNothing);
    expect(w.t.requestsOf('routing.apps_get'), isEmpty);
  });

  testWidgets('exclude: pick from the list with search, apply; the status and the row follow', (tester) async {
    final w = _World();
    final (_, app, p) = await _start(tester, w);
    await _openApps(tester);
    // The honest line about apps around the VPN.
    expect(find.byKey(const Key('apps.outsideNote')), findsOneWidget);
    // "All": no list, nothing to apply.
    expect(find.byType(CheckboxListTile), findsNothing);
    expect(find.byKey(const Key('apps.apply')), findsNothing);

    await _tap(tester, 'apps.mode.exclude');
    expect(_rows(tester), ['org.example.bank', 'org.example.browser', 'org.example.chat', 'org.example.maps']);
    // Icons are asked per row, from the platform.
    expect(p.iconRequests, containsAll(['org.example.bank', 'org.example.maps']));
    await tester.enterText(find.byKey(const Key('apps.search')), 'BAN');
    await tester.pumpAndSettle();
    expect(_rows(tester), ['org.example.bank']);
    await _tap(tester, 'apps.app.org.example.bank');
    await tester.enterText(find.byKey(const Key('apps.search')), '');
    await tester.pumpAndSettle();
    // A box ticked now stays in place until applied.
    expect(_rows(tester).first, 'org.example.bank');
    await _tap(tester, 'apps.app.org.example.maps');
    // The VPN is off: no reconnect warning.
    expect(find.byKey(const Key('apps.reconnect')), findsNothing);
    await _tap(tester, 'apps.apply');
    expect(w.t.requestsOf('routing.apps_set').single, {
      'mode': 'exclude',
      'packages': ['org.example.bank', 'org.example.maps'],
    });
    expect(w.apps.mode, 'exclude');
    expect(find.byKey(const Key('apps.apply')), findsNothing);
    expect(app.appsBypass, isTrue);
    // Applied: the selected ones on top.
    expect(find.text('Selected'), findsOneWidget);
    expect(_rows(tester), ['org.example.bank', 'org.example.maps', 'org.example.browser', 'org.example.chat']);

    await tester.pageBack();
    await tester.pumpAndSettle();
    expect(find.text('For all networks on this phone · all but selected (2)'), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();
    expect(find.text('What goes through the VPN: Everything; apps: all but selected (2)'), findsOneWidget);
    await _tap(tester, 'connection.toggle');
    expect(find.text('VPN is on · some traffic goes direct'), findsOneWidget);
    // The direct counter is the engine's: apps around the VPN never reach
    // it, so the traffic line does not claim to count them.
    w.t.emit('vpn.stats', {'uplink': 3000000, 'downlink': 5000000, 'direct_uplink': 0, 'direct_downlink': 0});
    await tester.pumpAndSettle();
    expect(find.textContaining('direct 0'), findsNothing);
  });

  testWidgets('with the VPN on, applying warns that it reconnects', (tester) async {
    final w = _World(
      apps: FakeApps(mode: 'exclude', packages: ['org.example.chat']),
    );
    await _start(tester, w);
    await _tap(tester, 'connection.toggle');
    await _openApps(tester);
    await _tap(tester, 'apps.app.org.example.bank');
    expect(find.text('The VPN will reconnect: open connections will break.'), findsOneWidget);
    await _tap(tester, 'apps.apply');
    expect(w.apps.packages, ['org.example.bank', 'org.example.chat']);
  });

  testWidgets('only: at least one app; an emptied list cannot be applied', (tester) async {
    final w = _World();
    await _start(tester, w);
    await _openApps(tester);
    await _tap(tester, 'apps.mode.only');
    expect(find.byKey(const Key('apps.pickOne')), findsOneWidget);
    expect(tester.widget<FilledButton>(find.byKey(const Key('apps.apply'))).onPressed, isNull);
    await _tap(tester, 'apps.app.org.example.browser');
    expect(find.byKey(const Key('apps.pickOne')), findsNothing);
    await _tap(tester, 'apps.apply');
    expect(w.apps.mode, 'only');
    expect(w.apps.packages, ['org.example.browser']);
    // The core's own refusal reads plainly too.
    final l = lookupAppLocalizations(const Locale('en'));
    expect(errorText(l, CoreException('apps_empty', 'x')), contains('at least one app'));
    expect(errorText(l, CoreException('limit_exceeded', '1001 apps, more than the limit of 1000')), contains('1,000'));
  });

  testWidgets('lockdown: apps around the VPN lose the network', (tester) async {
    final w = _World();
    final p = FakePlatform(systemVpn: true, platformName: 'android')..lockdown = true;
    await _start(tester, w, platform: p);
    await _openApps(tester);
    // "All": nothing goes around the VPN, no warning.
    expect(find.byKey(const Key('apps.lockdown')), findsNothing);
    await _tap(tester, 'apps.mode.exclude');
    expect(find.byKey(const Key('apps.lockdown')), findsOneWidget);
    expect(find.textContaining('Block connections without VPN'), findsOneWidget);
  });

  testWidgets('selected apps that are not installed: shown, and "only" says all go through', (tester) async {
    final w = _World(
      apps: FakeApps(mode: 'only', packages: ['org.example.gone']),
    );
    await _start(tester, w);
    await _openApps(tester);
    expect(_rows(tester).first, 'org.example.gone');
    expect(find.text('not installed'), findsOneWidget);
    expect(find.byKey(const Key('apps.noneInstalled')), findsOneWidget);
    await _tap(tester, 'apps.app.org.example.chat');
    expect(find.byKey(const Key('apps.noneInstalled')), findsNothing);
    // Unticked, a package not on the device stays listed until applied.
    await _tap(tester, 'apps.app.org.example.gone');
    expect(_rows(tester).first, 'org.example.gone');
    await _tap(tester, 'apps.apply');
    expect(w.apps.packages, ['org.example.chat']);
    expect(find.text('not installed'), findsNothing);
  });

  testWidgets('a damaged setting: every app through the VPN, start over', (tester) async {
    final w = _World(apps: FakeApps()..getError = 'storage_corrupt');
    final (_, app, _) = await _start(tester, w);
    expect(app.appsDamaged, isTrue);
    await _openApps(tester, damaged: true);
    expect(find.byKey(const Key('apps.damaged')), findsOneWidget);
    await _tap(tester, 'apps.reset');
    expect(w.t.requestsOf('routing.apps_set').single, {'mode': 'all', 'packages': []});
    expect(find.byKey(const Key('apps.mode.all')), findsOneWidget);
    expect(app.appsDamaged, isFalse);
  });

  testWidgets('leaving with changes not applied asks first', (tester) async {
    final w = _World();
    await _start(tester, w);
    await _openApps(tester);
    await _tap(tester, 'apps.mode.exclude');
    await tester.pageBack();
    await tester.pumpAndSettle();
    expect(find.text('Discard the changes?'), findsOneWidget);
    await tester.tap(find.text('Discard'));
    await tester.pumpAndSettle();
    expect(find.text('What goes through the VPN'), findsOneWidget);
    expect(w.t.requestsOf('routing.apps_set'), isEmpty);
  });

  testWidgets('the controller follows routing.apps_changed', (tester) async {
    final w = _World();
    final (_, app, _) = await _start(tester, w);
    expect(app.appsBypass, isFalse);
    w.apps.mode = 'only';
    w.apps.packages = ['org.example.bank'];
    w.t.emit('routing.apps_changed', {'mode': 'only'});
    await tester.pumpAndSettle();
    expect(app.appsBypass, isTrue);
    expect(find.text('What goes through the VPN: Everything; apps: only selected (1)'), findsOneWidget);
  });

  testWidgets('diagnostics: the mode and a count, never the packages', (tester) async {
    final w = _World(
      apps: FakeApps(mode: 'exclude', packages: ['org.example.bank']),
    );
    final (_, app, _) = await _start(tester, w);
    await app.setApps(packages: ['org.example.bank', 'org.example.maps']);
    final report = await buildDiagnostics(app);
    expect(report, contains('"apps"'));
    expect(report, contains('"packages": 2'));
    expect(report, isNot(contains('org.example')));
  });
}
