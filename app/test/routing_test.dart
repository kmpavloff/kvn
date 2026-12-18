// Split tunnelling by address (docs/M5.md, 11; step M5.1): the row on the
// connection screen and the split status and traffic, the screen "What
// goes through the VPN" (mode, my sites with the core's checks and limits,
// import with a preview, lists, export, check a site), the controller
// following routing.changed, a damaged settings file, the entry from the
// networks list, the diagnostics summary without sites, and macOS (step
// M5.5: no apps, status from the extension); presets, lists by link, updating the lists and
// the hints of a mode with nothing to do (step M5.3).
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

  testWidgets('macOS (step M5.5): the row and the screen without apps, status and traffic from the extension', (
    tester,
  ) async {
    // A wide desktop window.
    tester.view.physicalSize = const Size(1440, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final w = _World(
      routing: FakeRouting(
        mode: 'except',
        rules: [
          {'entry': 'bank.example.ru', 'action': 'direct'},
        ],
      ),
    );
    final platform = FakePlatform(platformName: 'macos', systemVpn: true)
      ..vpnStateResponse = '{"result":{"state":"stopped","mode":"tun"}}';
    final (_, app, _) = await _start(tester, w, platform: platform);
    expect(app.routingAvailable, isTrue);
    expect(app.appsOffered, isFalse);
    expect(app.splitRouting, isTrue);
    expect(find.text('What goes through the VPN: Everything except selected'), findsOneWidget);
    // The core keeps the lists up to date while the UI is visible, though
    // the engine runs in the extension (its link is not the core's).
    expect(w.t.requestsOf('vpn.monitor').last, {'foreground': true});
    expect(w.t.requestsOf('vpn.check'), isEmpty);

    // The system VPN; the state and counters come from the extension.
    await _tap(tester, 'connection.toggle');
    expect(platform.vpnConnects, 1);
    platform.status({
      'state': 'running',
      'mode': 'tun',
      'stats': {'uplink': 3000000, 'downlink': 5000000, 'direct_uplink': 1000000, 'direct_downlink': 1000000},
    });
    await tester.pumpAndSettle();
    expect(find.text('VPN is on · some traffic goes direct'), findsOneWidget);
    expect(find.textContaining('direct 2 MB'), findsOneWidget);

    await _openScreen(tester);
    // No apps on macOS (per-app VPN needs device management there).
    expect(find.byKey(const Key('routing.apps')), findsNothing);
    expect(find.text('bank.example.ru'), findsOneWidget);
    // The content keeps a readable width in a wide window.
    expect(tester.getSize(find.byKey(const Key('routing.mode.all'))).width, lessThanOrEqualTo(720));
    // The full list's note speaks of the Mac, not of a phone.
    expect(find.textContaining('about 70 MB more of the Mac’s memory'), findsOneWidget);
    expect(find.textContaining('phone’s memory'), findsNothing);

    // Import asks the platform for files up to the core's limit (macOS
    // read 64 KB at most before).
    platform.nextFile = const PickedFile('text', 'blocked.example.com\n');
    await _tap(tester, 'routing.menu');
    await tester.tap(find.byKey(const Key('routing.import')));
    await tester.pumpAndSettle();
    expect(platform.pickLimits.last, 8388608);
  });

  testWidgets('no row with an older core', (tester) async {
    final w = _World();
    w.routing.getError = 'unknown_method';
    final (_, app, _) = await _start(tester, w, platform: FakePlatform(platformName: 'macos'));
    expect(app.routingAvailable, isFalse);
    expect(find.byKey(const Key('connection.routing')), findsNothing);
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
    expect(
      find.descendant(of: find.byKey(const Key('routing.rule.0')), matching: find.text('through VPN')),
      findsOneWidget,
    );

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
    expect(find.text('Lists from files'), findsOneWidget);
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
    expect(find.text('Lists from files'), findsNothing);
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

  testWidgets('presets: the snapshot at once, on and off, the full list downloads with its note, sources', (
    tester,
  ) async {
    final w = _World(routing: FakeRouting(mode: 'except'));
    await _start(tester, w);
    await _openScreen(tester);
    expect(find.text('Ready-made lists'), findsOneWidget);
    expect(find.text('Russian sites and services'), findsOneWidget);
    expect(find.text('Russian networks: all addresses'), findsOneWidget);
    expect(find.text('Blocked in Russia and closed to it'), findsOneWidget);
    expect(find.text('Blocked: the full list'), findsOneWidget);
    // The display order: Russian sites, their networks, then the blocked.
    final ys = [
      for (final id in ['ru-direct', 'ru-direct-ip', 'ru-blocked', 'ru-blocked-full'])
        tester.getTopLeft(find.byKey(Key('routing.preset.$id'))).dy,
    ];
    expect(ys, orderedEquals([...ys]..sort()));
    expect(
      tester.getTopLeft(find.byKey(const Key('routing.preset.ru-direct'))).dy,
      lessThan(tester.getTopLeft(find.byKey(const Key('routing.preset.ru-blocked-full'))).dy),
    );
    expect(find.byKey(const Key('routing.preset.ru-blocked-full.note')), findsOneWidget);
    expect(find.byKey(const Key('routing.preset.ru-direct-ip.note')), findsOneWidget);
    expect(find.textContaining('About 13 thousand networks'), findsOneWidget);
    expect(find.textContaining('about 40 MB of the phone’s memory'), findsOneWidget);
    // "Everything except" with nothing direct: the hint.
    expect(find.byKey(const Key('routing.hint')), findsOneWidget);
    expect(find.textContaining('Right now everything goes through the VPN'), findsOneWidget);

    await _tap(tester, 'routing.preset.ru-direct.switch');
    expect(w.t.requestsOf('routing.set').last, {
      'lists': [
        {'preset': 'ru-direct', 'enabled': true},
      ],
    });
    expect(
      find.descendant(
        of: find.byKey(const Key('routing.preset.ru-direct')),
        matching: find.textContaining('Built-in copy of'),
      ),
      findsOneWidget,
    );
    expect(find.byKey(const Key('routing.hint')), findsNothing);

    // Off: kept with its source, sent with the preset's ID.
    await _tap(tester, 'routing.preset.ru-direct.switch');
    expect(w.t.requestsOf('routing.set').last, {
      'lists': [
        {'id': 'ru-direct', 'action': 'direct', 'enabled': false, 'preset': 'ru-direct'},
      ],
    });
    expect(find.byKey(const Key('routing.hint')), findsOneWidget);

    // The full list: downloaded when turned on.
    await _tap(tester, 'routing.preset.ru-blocked-full.switch');
    final full = find.byKey(const Key('routing.preset.ru-blocked-full'));
    expect(find.descendant(of: full, matching: find.text('Downloading…')), findsOneWidget);
    w.routing.finishDownloads(domains: 75000, cidrs: 12000);
    await tester.pumpAndSettle();
    expect(find.descendant(of: full, matching: find.text('Downloading…')), findsNothing);
    expect(find.descendant(of: full, matching: find.textContaining('Updated ')), findsOneWidget);
    expect(find.descendant(of: full, matching: find.textContaining('sites: 75000')), findsOneWidget);

    await _tap(tester, 'routing.notice');
    expect(find.byKey(const Key('routing.notice.text')), findsOneWidget);
    expect(find.textContaining('MIT License'), findsOneWidget);
  });

  testWidgets('lists by link: a link that will not do, add, downloading, a failed update, stale, remove', (
    tester,
  ) async {
    final w = _World(routing: FakeRouting(mode: 'only'));
    await _start(tester, w);
    await _openScreen(tester);
    expect(find.text('Lists by link'), findsOneWidget);
    // "Only selected" with nothing through the VPN: the hint.
    expect(find.textContaining('Right now everything goes direct'), findsOneWidget);

    await _tap(tester, 'routing.url.add');
    await tester.enterText(find.byKey(const Key('routing.url')), 'https://192.168.1.1/list.txt');
    await tester.tap(find.byKey(const Key('routing.url.save')));
    await tester.pumpAndSettle();
    expect(find.textContaining('it must be an https link to a site on the Internet'), findsOneWidget);
    expect(w.routing.lists, isEmpty);

    // Without the scheme: https.
    await tester.enterText(find.byKey(const Key('routing.url')), 'lists.example.org/blocked.txt');
    await tester.tap(find.byKey(const Key('routing.url.save')));
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('routing.set').last, {
      'lists': [
        // "Only selected": a list goes through the VPN by default.
        {'id': 'url-1', 'url': 'https://lists.example.org/blocked.txt', 'action': 'proxy', 'enabled': true},
      ],
    });
    expect(find.text('List “lists.example.org” added'), findsOneWidget);
    final tile = find.byKey(const Key('routing.list.0'));
    expect(find.descendant(of: tile, matching: find.text('lists.example.org')), findsOneWidget);
    expect(find.descendant(of: tile, matching: find.text('Downloading…')), findsOneWidget);

    w.routing.finishDownloads();
    await tester.pumpAndSettle();
    expect(
      find.descendant(of: tile, matching: find.text('through VPN · sites: 3 · addresses and networks: 1')),
      findsOneWidget,
    );
    expect(find.descendant(of: tile, matching: find.textContaining('Updated ')), findsOneWidget);
    expect(find.byKey(const Key('routing.hint')), findsNothing);

    // A later update fails, and the copy is old: the copy still applies.
    w.routing.failing['https://lists.example.org/blocked.txt'] = 'fetch_failed';
    w.routing.stale.add('url-1');
    w.t.emit('routing.updated', {'id': w.routing.id, 'lists': []});
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: tile,
        matching: find.text('Not updated: the source did not answer. The previous copy applies.'),
      ),
      findsOneWidget,
    );
    expect(find.descendant(of: tile, matching: find.textContaining('Not updated for a long time')), findsOneWidget);

    // Off: sent by its link, never as text.
    await _tap(tester, 'routing.list.0.switch');
    final off = (w.t.requestsOf('routing.set').last['lists'] as List).single as Map;
    expect(off, {
      'id': 'url-1',
      'name': 'lists.example.org',
      'action': 'proxy',
      'enabled': false,
      'url': 'https://lists.example.org/blocked.txt',
    });

    await _tap(tester, 'routing.list.0.menu');
    await tester.tap(find.byKey(const Key('routing.list.0.delete')));
    await tester.pumpAndSettle();
    expect(find.text('Its sites stop applying; the downloaded copy is deleted.'), findsOneWidget);
    await tester.tap(find.widgetWithText(FilledButton, 'Remove'));
    await tester.pumpAndSettle();
    expect(w.routing.lists, isEmpty);
  });

  testWidgets('a list that did not download names why; a list over a limit names the limit', (tester) async {
    final w = _World(routing: FakeRouting(mode: 'only'));
    w.routing.lists = [
      {'id': 'url-1', 'name': 'Big', 'action': 'proxy', 'enabled': true, 'url': 'https://lists.example.org/big.txt'},
      {'id': 'file-1', 'name': 'Mine', 'action': 'proxy', 'enabled': true, 'file': 'f1'.padRight(64, '0')},
    ];
    w.routing.files['f1'.padRight(64, '0')] = (90000, 0);
    w.routing.failing['https://lists.example.org/big.txt'] = 'server_unreachable';
    w.routing.overrides['file-1'] = {
      'active': false,
      'error': 'limit_exceeded',
      'limit': {'what': 'domains', 'value': 100500, 'max': 100000},
    };
    await _start(tester, w);
    await _openScreen(tester);
    expect(find.text('Not downloaded: no connection to the VPN server.'), findsOneWidget);
    expect(
      find.text('Does not apply: with the other lists that is 100,500 sites, and at most 100,000 are allowed.'),
      findsOneWidget,
    );
  });

  testWidgets('update the lists: routing.update, and what happened in plain words', (tester) async {
    final w = _World(routing: FakeRouting(mode: 'except'));
    await _start(tester, w);
    await _openScreen(tester);
    await _tap(tester, 'routing.menu');
    await tester.tap(find.byKey(const Key('routing.update')));
    await tester.pumpAndSettle();
    expect(w.t.requestsOf('routing.update').single['force'], true);
    expect(find.text('Nothing to update: turn on a ready-made list or add a list by link.'), findsOneWidget);
    await tester.pumpAndSettle(const Duration(seconds: 5));

    await _tap(tester, 'routing.preset.ru-direct.switch');
    await _tap(tester, 'routing.menu');
    await tester.tap(find.byKey(const Key('routing.update')));
    await tester.pumpAndSettle();
    expect(find.text('The lists are up to date'), findsOneWidget);
    await tester.pumpAndSettle(const Duration(seconds: 5));

    w.routing.updateErrors['ru-direct'] = {'code': 'server_unreachable', 'message': 'no node'};
    await _tap(tester, 'routing.menu');
    await tester.tap(find.byKey(const Key('routing.update')));
    await tester.pumpAndSettle();
    expect(
      find.text('1 of 1 were not updated: no connection to the VPN server. The previous copies apply.'),
      findsOneWidget,
    );
  });

  testWidgets('everything through the VPN: presets and lists kept but not in force, no hint', (tester) async {
    final w = _World(routing: FakeRouting(mode: 'all'));
    w.routing.lists = [
      {'id': 'ru-direct', 'action': 'direct', 'enabled': true, 'preset': 'ru-direct'},
    ];
    await _start(tester, w);
    await _openScreen(tester);
    expect(find.byKey(const Key('routing.allNote')), findsOneWidget);
    expect(find.byKey(const Key('routing.hint')), findsNothing);
    expect(tester.widget<Switch>(find.byKey(const Key('routing.preset.ru-direct.switch'))).value, isTrue);
  });

  testWidgets('check a site: the preset that decided by its title', (tester) async {
    final w = _World(routing: FakeRouting(mode: 'only'));
    w.routing.lists = [
      {'id': 'ru-blocked', 'action': 'proxy', 'enabled': true, 'preset': 'ru-blocked'},
    ];
    await _start(tester, w);
    await _openScreen(tester);
    await tester.enterText(find.byKey(const Key('routing.check.query')), 'rutracker.org');
    await _tap(tester, 'routing.check.run');
    expect(find.text('rutracker.org goes through the VPN'), findsOneWidget);
    expect(find.text('By its name: the list “Blocked in Russia and closed to it”.'), findsOneWidget);
  });

  testWidgets('Russian networks: downloaded when turned on, and the check names it', (tester) async {
    final w = _World(routing: FakeRouting(mode: 'except'));
    await _start(tester, w);
    await _openScreen(tester);
    await _tap(tester, 'routing.preset.ru-direct-ip.switch');
    expect(w.t.requestsOf('routing.set').last, {
      'lists': [
        {'preset': 'ru-direct-ip', 'enabled': true},
      ],
    });
    final tile = find.byKey(const Key('routing.preset.ru-direct-ip'));
    expect(find.descendant(of: tile, matching: find.text('Downloading…')), findsOneWidget);
    w.routing.finishDownloads(domains: 0, cidrs: 13000);
    await tester.pumpAndSettle();
    expect(find.descendant(of: tile, matching: find.text('addresses and networks: 13000')), findsOneWidget);
    await tester.enterText(find.byKey(const Key('routing.check.query')), '77.88.55.60');
    await _tap(tester, 'routing.check.run');
    expect(find.text('77.88.55.60 goes direct'), findsOneWidget);
    expect(find.text('By its address: the list “Russian networks: all addresses”.'), findsOneWidget);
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
    // The structured limit wins over the message.
    expect(
      errorText(l, CoreException('limit_exceeded', 'anything', limit: const ErrorLimit('cidrs', 30001, 30000))),
      'Too many addresses and networks in all lists together: at most 30,000. Nothing was changed.',
    );
    expect(
      errorText(l, CoreException('limit_exceeded', '', limit: const ErrorLimit('file_bytes', 9000000, 8388608))),
      'The file is larger than 8.4 MB.',
    );
    expect(text('url_refused', 'list 1: URL not allowed'), startsWith('This link will not do'));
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
