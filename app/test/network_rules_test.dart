// The network's rules (docs/M5.md 4, 11; step M5.4). On the device: the
// mode "as the network sets" only when the network has rules, chosen for
// a device that follows the network (the default, M5.1 installs too), the
// network's lists read-only and marked "from the network", the override
// to "everything through the VPN", a network rule in "check a site", a
// profile refresh that brings new rules (routing.changed), rules this
// version cannot read. For the admin: Settings → Rules for all devices
// (mode, presets, sites, lists by link, removal), where the change landed
// and the servers that do not hand the rules to devices; the server's
// note.
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

Map<String, Object?> _network({String mode = 'except'}) => {
  'mode': mode,
  'lists': [
    FakeRouting.networkList(
      id: 'sites-proxy',
      name: 'Work',
      action: 'proxy',
      entries: [
        'work.example.com',
        'mail.example.com',
        'wiki.example.com',
        'a.example.com',
        'b.example.com',
        'c.example.com',
      ],
      domains: 6,
    ),
    FakeRouting.networkList(id: 'ru-direct', action: 'direct', preset: 'ru-direct', domains: 930, cidrs: 1130),
    FakeRouting.networkList(id: 'future', action: 'direct', preset: 'ru-future', error: 'unknown_preset'),
  ],
};

Future<(FakeTransport, FakeRouting, AppController)> _client(WidgetTester tester, FakeRouting routing) async {
  final acc = FakeAccesses(states: [profileJson()]);
  final t = FakeTransport({
    ...acc.methods(),
    ...routing.methods(),
    'cluster.state': (_) => clusterJson(),
    'vpn.state': (_) => {'state': 'stopped'},
    'vpn.servers': (_) => {'servers': [], 'pinned': ''},
    'core.version': (_) => {'version': '0.1.0-dev', 'xray_core': '26.11.9', 'xray_node': '26.11.9', 'api': 1},
    'operation.list': (_) => {'operations': []},
  });
  acc.t = t;
  routing.t = t;
  final c = AppController(core: KvnCore(t), platform: FakePlatform());
  await c.start();
  c.localeValue.value = const Locale('en');
  await tester.pumpWidget(KvnApp(controller: c));
  await tester.pumpAndSettle();
  return (t, routing, c);
}

Future<void> _tap(WidgetTester tester, String key) async {
  final f = find.byKey(Key(key));
  await tester.ensureVisible(f);
  await tester.pump();
  await tester.tap(f);
  await tester.pumpAndSettle();
}

String _group(WidgetTester tester) => tester.widget<RadioGroup<String>>(find.byType(RadioGroup<String>)).groupValue!;

Future<(FakeTransport, FakeNetworkRules)> _admin(
  WidgetTester tester,
  FakeNetworkRules rules, {
  Map<String, FakeMethod> extra = const {},
}) async {
  final t = FakeTransport({
    'vpn.state': (_) => {'state': 'stopped'},
    'core.version': (_) => {'version': '0.1.0-dev', 'xray_core': '26.11.9', 'xray_node': '26.11.9', 'api': 1},
    'profile.state': (_) => throw FakeError('not_enrolled', 'no invite accepted'),
    'client.list': (_) => {'clients': []},
    'server.list': (_) => {'servers': []},
    'server.status': (_) => {'servers': []},
    'cluster.state': (_) => clusterJson(initialized: true, servers: 2),
    ...rules.methods(),
    ...extra,
  });
  rules.t = t;
  final c = AppController(core: KvnCore(t), platform: FakePlatform());
  await c.start();
  c.localeValue.value = const Locale('en');
  await tester.pumpWidget(KvnApp(controller: c));
  await tester.pumpAndSettle();
  await tester.tap(find.text('Settings'));
  await tester.pumpAndSettle();
  await _tap(tester, 'settings.networkRules');
  expect(find.text('Rules for all devices'), findsWidgets);
  return (t, rules);
}

void main() {
  testWidgets('no network rules: no "as the network sets", no section (as in M5.1)', (tester) async {
    await _client(tester, FakeRouting());
    await _tap(tester, 'connection.routing');
    expect(find.byKey(const Key('routing.mode.network')), findsNothing);
    expect(find.text('Network rules'), findsNothing);
    // The M5.1 default (mode "network") shows as everything.
    expect(_group(tester), 'all');
  });

  testWidgets('network rules: the mode is chosen by default, the lists are marked, the user overrides', (tester) async {
    final r = FakeRouting()..network = _network();
    final (t, _, app) = await _client(tester, r);
    // The row says what applies: the network's mode.
    expect(find.text('What goes through the VPN: Everything except selected'), findsOneWidget);
    expect(app.splitRouting, isTrue);
    await _tap(tester, 'connection.routing');
    expect(_group(tester), 'network');
    expect(find.text('As the network sets'), findsOneWidget);
    expect(find.textContaining('Now: “Everything except selected”'), findsOneWidget);

    // The network's lists: read-only, marked, with what they hold.
    await tester.ensureVisible(find.byKey(const Key('routing.network.explain')));
    expect(find.text('Network rules'), findsOneWidget);
    expect(find.text('from the network'), findsNWidgets(3));
    expect(find.text('Work'), findsOneWidget);
    expect(find.textContaining('work.example.com, mail.example.com'), findsOneWidget);
    expect(find.textContaining('and 1 more'), findsOneWidget);
    expect(find.text('Russian sites and services'), findsWidgets);
    expect(find.text('Does not apply: this version of the app does not know this list.'), findsOneWidget);
    expect(find.byKey(const Key('routing.network.off')), findsNothing);
    expect(find.byKey(const Key('routing.network.0.switch')), findsNothing);

    // Everything through the VPN: the network's lists stop applying.
    await _tap(tester, 'routing.mode.all');
    expect(t.requestsOf('routing.set').last, {'mode': 'all'});
    expect(_group(tester), 'all');
    expect(find.byKey(const Key('routing.network.off')), findsOneWidget);
    // And back to the network.
    await _tap(tester, 'routing.mode.network');
    expect(t.requestsOf('routing.set').last, {'mode': 'network'});
    expect(_group(tester), 'network');
  });

  testWidgets('the network sets lists but no mode: everything through the VPN for "as the network sets"', (
    tester,
  ) async {
    final r = FakeRouting()..network = _network(mode: '');
    await _client(tester, r);
    await _tap(tester, 'connection.routing');
    expect(_group(tester), 'network');
    expect(find.text('The network’s administrator set no mode: everything goes through the VPN.'), findsOneWidget);
    await tester.ensureVisible(find.byKey(const Key('routing.network.explain')));
    expect(find.byKey(const Key('routing.network.off')), findsOneWidget);
  });

  testWidgets('a mode chosen on the device stays when the network has rules', (tester) async {
    final r = FakeRouting(mode: 'only')..network = _network();
    await _client(tester, r);
    await _tap(tester, 'connection.routing');
    expect(_group(tester), 'only');
    expect(find.byKey(const Key('routing.mode.network')), findsOneWidget);
  });

  testWidgets('rules arriving with a profile refresh show up (routing.changed)', (tester) async {
    final r = FakeRouting();
    final (t, _, _) = await _client(tester, r);
    await _tap(tester, 'connection.routing');
    expect(find.byKey(const Key('routing.mode.network')), findsNothing);
    r.network = _network();
    t.emit('routing.changed', {'id': r.id, 'source': 'network'});
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('routing.mode.network')), findsOneWidget);
    expect(_group(tester), 'network');
  });

  testWidgets('check a site names the network rule', (tester) async {
    final r = FakeRouting()..network = _network();
    await _client(tester, r);
    await _tap(tester, 'connection.routing');
    await tester.enterText(find.byKey(const Key('routing.check.query')), 'work.example.com');
    await _tap(tester, 'routing.check.run');
    expect(find.text('work.example.com goes through the VPN'), findsOneWidget);
    expect(find.text('By its name: the network’s list “Work”.'), findsOneWidget);
  });

  testWidgets('rules this version cannot read: said, nothing else', (tester) async {
    final r = FakeRouting()..networkUnreadable = true;
    await _client(tester, r);
    await _tap(tester, 'connection.routing');
    expect(find.byKey(const Key('routing.network.unreadable')), findsOneWidget);
    expect(find.byKey(const Key('routing.mode.network')), findsNothing);
  });

  testWidgets('admin: nothing set yet; a preset, the mode, a site; where it landed', (tester) async {
    final rules = FakeNetworkRules(
      servers: [
        {'name': 'vps1', 'node_id': 'n1', 'routing': true},
        {'name': 'vps2', 'node_id': 'n2', 'routing': false},
        {'name': 'vps3', 'node_id': 'n3', 'routing': null},
      ],
    );
    final (t, _) = await _admin(tester, rules);
    expect(find.byKey(const Key('netrules.none')), findsOneWidget);
    expect(find.textContaining('Everyone can override them on their own device'), findsOneWidget);
    expect(
      find.text('Devices do not get the network’s rules through these servers — update them: vps2.'),
      findsOneWidget,
    );
    expect(find.text('Could not check: vps3.'), findsOneWidget);
    expect(_group(tester), '');
    expect(find.byKey(const Key('netrules.clear')), findsNothing);

    await _tap(tester, 'netrules.preset.ru-direct.switch');
    expect(t.requestsOf('cluster.routing_set').last, {
      'lists': [
        {'id': 'ru-direct', 'action': 'direct', 'preset': 'ru-direct'},
      ],
    });
    expect(find.text('Saved on 2 of 3 servers'), findsOneWidget);

    await _tap(tester, 'netrules.mode.except');
    expect(t.requestsOf('cluster.routing_set').last, {'mode': 'except'});
    expect(_group(tester), 'except');

    // A site that goes direct (the default in "everything except").
    await _tap(tester, 'netrules.addSite');
    await tester.enterText(find.byKey(const Key('routing.entry')), 'bank.example.ru');
    await _tap(tester, 'routing.entry.save');
    expect(t.requestsOf('cluster.routing_set').last, {
      'lists': [
        {
          'id': 'sites-direct',
          'name': 'Sites direct',
          'action': 'direct',
          'entries': ['bank.example.ru'],
        },
        {'id': 'ru-direct', 'action': 'direct', 'preset': 'ru-direct'},
      ],
    });
    expect(find.byKey(const Key('netrules.site.0')), findsOneWidget);

    // One through the VPN goes first; a bad entry keeps the dialog open.
    await _tap(tester, 'netrules.addSite');
    await tester.enterText(find.byKey(const Key('routing.entry')), 'printer.local');
    await _tap(tester, 'routing.entry.save');
    expect(find.byKey(const Key('routing.entry')), findsOneWidget);
    await tester.enterText(find.byKey(const Key('routing.entry')), 'blocked.example.org');
    await tester.tap(
      find.descendant(of: find.byKey(const Key('routing.entry.action')), matching: find.text('Through the VPN')),
    );
    await tester.pumpAndSettle();
    await _tap(tester, 'routing.entry.save');
    final lists = t.requestsOf('cluster.routing_set').last['lists'] as List;
    expect([for (final l in lists) (l as Map)['id']], ['sites-proxy', 'sites-direct', 'ru-direct']);

    // The preset off.
    await _tap(tester, 'netrules.preset.ru-direct.switch');
    expect(
      [for (final l in t.requestsOf('cluster.routing_set').last['lists'] as List) (l as Map)['id']],
      ['sites-proxy', 'sites-direct'],
    );
  });

  testWidgets('admin: a list by link, a refused link, removal, clearing, not delivered', (tester) async {
    final rules = FakeNetworkRules(mode: 'only')..exists = true;
    final (t, _) = await _admin(tester, rules);
    expect(_group(tester), 'only');

    await _tap(tester, 'netrules.addUrl');
    await tester.enterText(find.byKey(const Key('routing.url')), 'http://lists.example.org/a.txt');
    await _tap(tester, 'routing.url.save');
    expect(find.byKey(const Key('routing.url')), findsOneWidget); // refused: stays open
    await tester.enterText(find.byKey(const Key('routing.url')), 'lists.example.org/a.txt');
    await tester.enterText(find.byKey(const Key('routing.url.name')), 'Blocked');
    await _tap(tester, 'routing.url.save');
    expect(t.requestsOf('cluster.routing_set').last, {
      'lists': [
        {'id': 'url-1', 'name': 'Blocked', 'action': 'proxy', 'url': 'https://lists.example.org/a.txt'},
      ],
    });
    expect(find.text('Blocked'), findsOneWidget);

    // Not delivered: saved locally, said so, the state shown.
    rules.notDelivered = true;
    await _tap(tester, 'netrules.list.url-1.delete');
    await tester.tap(find.text('Remove').last);
    await tester.pumpAndSettle();
    expect(find.text('Saved, but no server got the change yet. It will be sent next time.'), findsOneWidget);
    expect(find.text('Blocked'), findsNothing);
    ScaffoldMessenger.of(tester.element(find.byKey(const Key('netrules.intro')))).removeCurrentSnackBar();
    await tester.pumpAndSettle();

    await _tap(tester, 'netrules.clear');
    await tester.tap(find.text('Remove the network’s rules').last);
    await tester.pumpAndSettle();
    expect(t.requestsOf('cluster.routing_set').last, {'clear': true});
    expect(find.byKey(const Key('netrules.none')), findsOneWidget);
  });

  testWidgets('admin: rules from a newer version are said to be replaced on save', (tester) async {
    final rules = FakeNetworkRules()..unreadable = true;
    await _admin(tester, rules);
    expect(find.byKey(const Key('netrules.unreadable')), findsOneWidget);
  });
}
