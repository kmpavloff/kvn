// Split tunnelling by address (docs/M5.md, 11; step M5.1): the row on the
// connection screen and the split status and traffic, the screen "What
// goes through the VPN" (mode, my sites with the core's checks and limits,
// import with a preview, lists, export, check a site), the controller
// following routing.changed, a damaged settings file, the entry from the
// networks list, the diagnostics summary without sites, and macOS (not
// offered in this step).
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/l10n/app_localizations.dart';
import 'package:kvn_app/platform.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:kvn_app/ui/messages.dart';
import 'package:kvn_app/ui/settings.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

class _World {
  _World({FakeRouting? routing, List<Map<String, Object?>>? states})
    : routing = routing ?? FakeRouting(),
      acc = FakeAccesses(states: states ?? [profileJson()]);

  final FakeRouting routing;
  final FakeAccesses acc;
  String vpn = 'stopped';
  late FakeTransport t;

  Map<String, FakeMethod> methods() => {
    ...acc.methods(),
    ...routing.methods(),
    'cluster.state': (_) => clusterJson(),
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
    'operation.list': (_) => {'operations': []},
  };
}

Future<(_World, AppController, FakePlatform)> _start(WidgetTester tester, _World w, {FakePlatform? platform}) async {
  w.t = FakeTransport(w.methods());
  w.acc.t = w.t;
  w.routing.t = w.t;
  final p = platform ?? FakePlatform();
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

Future<void> _openScreen(WidgetTester tester) async {
  await _tap(tester, 'connection.routing');
  expect(find.text('What goes through the VPN'), findsOneWidget);
}

Future<void> _addEntry(WidgetTester tester, String entry, {String? action}) async {
  await _tap(tester, 'routing.add');
  await tester.enterText(find.byKey(const Key('routing.entry')), entry);
  if (action != null) {
    await tester.tap(find.descendant(of: find.byKey(const Key('routing.entry.action')), matching: find.text(action)));
    await tester.pumpAndSettle();
  }
  await tester.tap(find.byKey(const Key('routing.entry.save')));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('connection screen: the row, the split status and traffic', (tester) async {
    final w = _World(
      routing: FakeRouting(
        mode: 'except',
        rules: [
          {'entry': 'bank.example.ru', 'action': 'direct'},
        ],
      ),
    );
    final (_, app, _) = await _start(tester, w, platform: FakePlatform(systemVpn: true));
    expect(app.splitRouting, isTrue);
    expect(find.text('What goes through the VPN: Everything except selected'), findsOneWidget);

    await _tap(tester, 'connection.toggle');
    expect(find.text('VPN is on · some traffic goes direct'), findsOneWidget);
    expect(
      find.text('The VPN is on: some traffic goes direct, as without a VPN; the rest goes through the server.'),
      findsOneWidget,
    );
    w.t.emit('vpn.stats', {
      'uplink': 3000000,
      'downlink': 5000000,
      'direct_uplink': 1000000,
      'direct_downlink': 1000000,
    });
    await tester.pumpAndSettle();
    expect(find.textContaining('direct 2 MB'), findsOneWidget);
    expect(find.textContaining('↑ 3 MB'), findsOneWidget);

    // Everything through the VPN again (e.g. from another screen): the
    // core says so with routing.changed, the status follows.
    await app.setRouting('', mode: 'all');
    await tester.pumpAndSettle();
    expect(find.text('What goes through the VPN: Everything'), findsOneWidget);
    expect(find.text('Connected'), findsOneWidget);
    expect(find.text('The VPN is on: all traffic of this device goes through the server.'), findsOneWidget);
    expect(find.textContaining('direct 2 MB'), findsNothing);
  });

  testWidgets('no row with an older core, and none on macOS in this step', (tester) async {
    final w = _World();
    final (_, app, _) = await _start(tester, w, platform: FakePlatform(platformName: 'macos'));
    expect(app.routingAvailable, isFalse);
    expect(find.byKey(const Key('connection.routing')), findsNothing);
    expect(w.t.requestsOf('routing.get'), isEmpty);
  });

  testWidgets('an older core without routing.get: no row', (tester) async {
    final w = _World();
    w.t = FakeTransport(w.methods()..remove('routing.get'));
    w.acc.t = w.t;
    final c = AppController(core: KvnCore(w.t), platform: FakePlatform());
    await c.start();
    c.localeValue.value = const Locale('en');
    await tester.pumpWidget(KvnApp(controller: c));
    await tester.pumpAndSettle();
    expect(find.text('Access is on'), findsOneWidget);
    expect(find.byKey(const Key('connection.routing')), findsNothing);
  });

  testWidgets('mode: plain explanations, saved at once, followed by the row', (tester) async {
    final w = _World();
    await _start(tester, w);
    expect(find.text('What goes through the VPN: Everything'), findsOneWidget);
    await _openScreen(tester);
    expect(find.text('For the network “Family” on this device. Changes apply at once.'), findsOneWidget);
    // The honest lines (docs/M5.md, 13.2).
    expect(find.textContaining('They go exactly as without a VPN.'), findsOneWidget);
    expect(find.textContaining('sees the names of sites that are not in the list'), findsOneWidget);
    // "As set by the network" is not offered before the network's rules.
    expect(find.byKey(const Key('routing.mode.network')), findsNothing);

    await _tap(tester, 'routing.mode.only');
    expect(w.t.requestsOf('routing.set').single, {'mode': 'only'});
    expect(w.routing.mode, 'only');
    expect(tester.widget<RadioGroup<String>>(find.byType(RadioGroup<String>)).groupValue, 'only');

    await tester.pageBack();
    await tester.pumpAndSettle();
    expect(find.text('What goes through the VPN: Only selected'), findsOneWidget);
  });

  testWidgets('my sites: add, a bad entry and a limit in plain words, change, delete', (tester) async {
    final w = _World(routing: FakeRouting(mode: 'except'));
    await _start(tester, w);
    await _openScreen(tester);
    expect(find.textContaining('Nothing here yet'), findsOneWidget);

    // In "everything except" a new entry goes direct by default.
    await _addEntry(tester, 'bank.example.ru');
    expect(w.t.requestsOf('routing.set').last, {
      'rules': [
        {'entry': 'bank.example.ru', 'action': 'direct'},
      ],
    });
    expect(find.text('bank.example.ru'), findsOneWidget);
    expect(find.text('direct'), findsOneWidget);

    // The core refuses an entry: the dialog stays open and says why.
    await _addEntry(tester, 'not a site');
    expect(find.byKey(const Key('routing.entry')), findsOneWidget);
    expect(find.textContaining('This does not look like a site or an address.'), findsOneWidget);
    expect(w.routing.rules, hasLength(1));
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();

    // A limit of the core.
    w.routing.maxRules = 1;
    await _addEntry(tester, 'video.example.org', action: 'Through the VPN');
    expect(find.textContaining('“My sites” can hold at most 1 entries.'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    w.routing.maxRules = 1000;

    // Change the entry's action.
    await _tap(tester, 'routing.rule.0');
    await tester.tap(
      find.descendant(of: find.byKey(const Key('routing.entry.action')), matching: find.text('Through the VPN')),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('routing.entry.save')));
    await tester.pumpAndSettle();
    expect(w.routing.rules.single, {'entry': 'bank.example.ru', 'action': 'proxy'});
    expect(find.text('through VPN'), findsOneWidget);

    await _tap(tester, 'routing.rule.0.menu');
    await tester.tap(find.byKey(const Key('routing.rule.0.delete')));
    await tester.pumpAndSettle();
    expect(w.routing.rules, isEmpty);
    expect(find.text('bank.example.ru'), findsNothing);
  });

  testWidgets('import from a file: preview, name and action, then the list with a switch', (tester) async {
    final w = _World(routing: FakeRouting(mode: 'only'));
    final (_, _, platform) = await _start(tester, w);
    await _openScreen(tester);

    // Not a list at all.
    platform.nextFile = const PickedFile('text', 'hello\nworld\n');
    await _tap(tester, 'routing.menu');
    await tester.tap(find.byKey(const Key('routing.import')));
    await tester.pumpAndSettle();
    expect(find.textContaining('No list of sites or addresses was found in the file'), findsOneWidget);
    expect(platform.pickLimits.last, 8388608);

    // Too large for the core.
    platform.nextFile = const PickedFile('too_large', null);
    await _tap(tester, 'routing.menu');
    await tester.tap(find.byKey(const Key('routing.import')));
    await tester.pumpAndSettle();
    expect(find.textContaining('The file is larger than 8.4 MB.'), findsOneWidget);

    const text = '# blocked\nblocked.example.com\nother.example.net\n198.51.100.0/24\nbad line\n';
    platform.nextFile = const PickedFile('text', text);
    await _tap(tester, 'routing.menu');
    await tester.tap(find.byKey(const Key('routing.import')));
    await tester.pumpAndSettle();
    expect(find.text('Format: sites, one per line'), findsOneWidget);
    expect(find.text('Sites: 2, addresses and networks: 1'), findsOneWidget);
    expect(find.text('Lines that could not be read and are skipped: 1'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('routing.import.name')), 'Blocked');
    await tester.tap(find.byKey(const Key('routing.import.save')));
    await tester.pumpAndSettle();
    final set = w.t.requestsOf('routing.set').last;
    expect(set['lists'], [
      // "Only selected": a list goes through the VPN by default.
      {'id': 'file-1', 'name': 'Blocked', 'action': 'proxy', 'enabled': true, 'text': text},
    ]);
    expect(find.text('List “Blocked” added'), findsOneWidget);
    expect(find.text('Lists'), findsOneWidget);
    expect(find.text('Blocked'), findsOneWidget);
    expect(find.text('through VPN · sites: 2 · addresses and networks: 1'), findsOneWidget);

    // Off: the stored file is kept, sent by its ID.
    await _tap(tester, 'routing.list.0.switch');
    final off = (w.t.requestsOf('routing.set').last['lists'] as List).single as Map;
    expect(off['enabled'], false);
    expect(off['file'], isNotEmpty);
    expect(off.containsKey('text'), isFalse);

    // Deleted after a question.
    await _tap(tester, 'routing.list.0.menu');
    await tester.tap(find.byKey(const Key('routing.list.0.delete')));
    await tester.pumpAndSettle();
    expect(find.text('Delete the list “Blocked”?'), findsOneWidget);
    await tester.tap(find.widgetWithText(FilledButton, 'Remove'));
    await tester.pumpAndSettle();
    expect(w.routing.lists, isEmpty);
    expect(find.text('Lists'), findsNothing);
  });

  testWidgets('export my sites: share or save the core\'s text', (tester) async {
    final w = _World(routing: FakeRouting(mode: 'except'));
    final (_, _, platform) = await _start(tester, w);
    await _openScreen(tester);
    await _tap(tester, 'routing.menu');
    await tester.tap(find.byKey(const Key('routing.export')));
    await tester.pumpAndSettle();
    expect(find.text('There is nothing in “My sites” to export yet.'), findsOneWidget);

    await _addEntry(tester, 'bank.example.ru');
    await _tap(tester, 'routing.menu');
    await tester.tap(find.byKey(const Key('routing.export')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('routing.export.save')));
    await tester.pumpAndSettle();
    expect(platform.savedTexts.single, ('kvn-my-sites.txt', '# kvn: my sites\n# direct\nbank.example.ru\n'));
  });

  testWidgets('check a site: by name, by default with the no-name note, the local network, a bad query', (
    tester,
  ) async {
    final w = _World(
      routing: FakeRouting(
        mode: 'except',
        rules: [
          {'entry': 'bank.example.ru', 'action': 'direct'},
        ],
      ),
    );
    await _start(tester, w);
    await _openScreen(tester);

    Future<void> check(String q) async {
      await tester.enterText(find.byKey(const Key('routing.check.query')), q);
      await _tap(tester, 'routing.check.run');
    }

    await check('bank.example.ru');
    expect(find.text('bank.example.ru goes direct'), findsOneWidget);
    expect(find.text('By its name: the entry “bank.example.ru” in “My sites”.'), findsOneWidget);

    await check('news.example.com');
    expect(find.text('news.example.com goes through the VPN'), findsOneWidget);
    expect(find.text('Nothing matches: this is the default of the chosen mode.'), findsOneWidget);
    expect(
      find.textContaining('Apps that connect without the site’s name are decided by the address.'),
      findsOneWidget,
    );

    await check('192.168.1.10');
    expect(find.text('192.168.1.10 goes direct'), findsOneWidget);
    expect(find.text('It is an address of the local network: it always goes direct.'), findsOneWidget);

    await check('what is this');
    expect(find.text('This does not look like a site or an address.'), findsOneWidget);
    expect(w.t.requestsOf('routing.check').map((r) => r['query']), [
      'bank.example.ru',
      'news.example.com',
      '192.168.1.10',
      'what is this',
    ]);
  });

  testWidgets('a damaged settings file: everything through the VPN, start over', (tester) async {
    final w = _World(routing: FakeRouting()..getError = 'storage_corrupt');
    final (_, app, _) = await _start(tester, w);
    expect(app.routingDamaged, isTrue);
    expect(find.text('What goes through the VPN: Everything'), findsOneWidget);
    await _openScreen(tester);
    expect(find.byKey(const Key('routing.damaged')), findsOneWidget);
    w.routing.getError = null;
    await _tap(tester, 'routing.reset');
    expect(w.t.requestsOf('routing.set').single, {'mode': 'all', 'rules': [], 'lists': []});
    expect(find.byKey(const Key('routing.damaged')), findsNothing);
    expect(find.byKey(const Key('routing.mode.all')), findsOneWidget);
    expect(app.routingDamaged, isFalse);
  });

  testWidgets('another connection from the networks list: its own settings', (tester) async {
    // The fake keeps settings of the second connection only.
    final w = _World(
      states: [profileJson(), otherProfile('c2', 'Friends')],
      routing: FakeRouting(id: 'a-000000000002', mode: 'only'),
    );
    await _start(tester, w);
    await tester.tap(find.byTooltip('Settings'));
    await tester.pumpAndSettle();
    await _tap(tester, 'settings.connections');
    final other = w.acc.ids[1];
    await _tap(tester, 'connections.menu.$other');
    await tester.tap(find.byKey(Key('connections.routing.$other')));
    await tester.pumpAndSettle();
    expect(other, w.routing.id);
    expect(w.t.requestsOf('routing.get').last, {'id': other});
    expect(find.text('For the network “Friends” on this device. Changes apply at once.'), findsOneWidget);
    expect(tester.widget<RadioGroup<String>>(find.byType(RadioGroup<String>)).groupValue, 'only');
    await _tap(tester, 'routing.mode.except');
    expect(w.t.requestsOf('routing.set').single, {'id': other, 'mode': 'except'});
  });

  testWidgets('diagnostics: the summary only, never the sites or list names', (tester) async {
    final w = _World(
      routing: FakeRouting(
        mode: 'except',
        rules: [
          {'entry': 'bank.example.ru', 'action': 'direct'},
        ],
      ),
    );
    final (_, app, _) = await _start(tester, w);
    final report = await buildDiagnostics(app);
    expect(report, contains('"routing"'));
    expect(report, contains('"mode_effective": "except"'));
    expect(report, isNot(contains('bank.example.ru')));
    // routing.changed in recent events carries only the connection's ID.
    await app.setRouting('', rules: const []);
    expect(app.recentEvents.where((e) => e.type == 'routing.changed').single.data, {'id': w.routing.id});
  });

  test('limit and list errors of the core in plain words', () {
    final l = lookupAppLocalizations(const Locale('en'));
    String text(String code, String message) => errorText(l, CoreException(code, message));
    expect(
      text('limit_exceeded', '100001 domains, more than the limit of 100000'),
      'Too many sites in all lists together: at most 100,000. Nothing was changed.',
    );
    expect(
      text('limit_exceeded', '30001 cidrs, more than the limit of 30000'),
      'Too many addresses and networks in all lists together: at most 30,000. Nothing was changed.',
    );
    expect(text('limit_exceeded', '17 lists, more than the limit of 16'), 'There can be at most 16 lists.');
    expect(text('limit_exceeded', '9000000 bytes, more than the limit of 8388608'), 'The file is larger than 8.4 MB.');
    expect(text('limit_exceeded', 'something new'), 'This is over a size limit of the lists. Nothing was changed.');
    expect(text('list_invalid', 'routing: list not recognised'), startsWith('No list of sites or addresses'));
    final ru = lookupAppLocalizations(const Locale('ru'));
    expect(
      // Grouped with a no-break space.
      errorText(
        ru,
        CoreException('limit_exceeded', '1001 entries in my sites, more than the limit of 1000'),
      ).replaceAll('\u00a0', ' '),
      'В «Моих сайтах» может быть не больше 1 000 записей.',
    );
  });
}
