// Screenshots of the main screens (lib/ui/theme.dart), light and dark, on a
// phone-sized surface in Russian, with real fonts. Skipped unless an output
// directory is given:
//
//   flutter test test/theme_screens_test.dart --dart-define=KVN_SCREENSHOTS=/some/dir
//
// Writes <dir>/<light|dark>/NN-name.png and <dir>/sheet.png (all screens
// side by side, light row above dark row).
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/core/models.dart';
import 'package:kvn_app/platform.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:kvn_app/ui/add_server.dart';
import 'package:kvn_app/ui/new_device.dart';
import 'package:kvn_app/ui/root.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

const _out = String.fromEnvironment('KVN_SCREENSHOTS');

/// The phone: logical size and pixel ratio of the pictures.
const _size = Size(390, 844);
const _ratio = 2.0;

final _boundary = GlobalKey();

const _symbols = '/System/Library/Fonts/Supplemental/Arial Unicode.ttf';

String _flutterRoot() {
  final env = Platform.environment['FLUTTER_ROOT'];
  if (env != null && env.isNotEmpty) return env;
  // <root>/bin/cache/artifacts/engine/<platform>/flutter_tester
  var dir = File(Platform.resolvedExecutable).parent;
  for (var i = 0; i < 5; i++) {
    dir = dir.parent;
  }
  return dir.path;
}

/// Roboto (what Android shows), Material icons and a monospace face from
/// the Flutter SDK; without them tests draw every glyph as a box.
Future<void> _loadFonts() async {
  final root = _flutterRoot();
  final material = '$root/bin/cache/artifacts/material_fonts';
  final mono = '$root/bin/cache/dart-sdk/bin/resources/devtools/assets/fonts/Roboto_Mono';
  Future<void> load(String family, List<String> files) async {
    final loader = FontLoader(family);
    for (final f in files) {
      final file = File(f);
      if (!file.existsSync()) throw StateError('font not found: $f');
      loader.addFont(Future.value(ByteData.sublistView(file.readAsBytesSync())));
    }
    await loader.load();
  }

  await load('Roboto', [
    for (final w in ['Light', 'Regular', 'Medium', 'Bold']) '$material/Roboto-$w.ttf',
  ]);
  await load('MaterialIcons', ['$material/MaterialIcons-Regular.otf']);
  await load('monospace', ['$mono/RobotoMono-Regular.ttf']);
  // Glyphs Roboto lacks (arrows) from a system font, if there is one
  // (macOS); the test engine has no fallback of its own.
  if (File(_symbols).existsSync()) await load('Symbols', [_symbols]);
}

Map<String, FakeMethod> _base() => {
  'vpn.state': (_) => {'state': 'stopped'},
  'core.version': (_) => {'version': '0.1.0', 'xray_core': '26.11.9', 'xray_node': '26.11.9', 'api': 1},
};

String _iso(DateTime t) => t.toUtc().toIso8601String();

Map<String, Object?> _profile({String state = 'active', String reason = ''}) => {
  ...profileJson(state: state, reason: reason, used: 12400000000, quota: 50000000000),
  'cluster_name': 'Семья',
  'client_name': 'Мама',
  'device_name': 'Телефон',
  'nodes': [
    {'id': 'n1', 'name': 'Амстердам', 'address': '203.0.113.5'},
  ],
};

Map<String, Object?> _person(String id, String name, String status, int devices, int used, int quota) => {
  'id': id,
  'name': name,
  'status': status,
  'devices': devices,
  'max_devices': 3,
  'quota_bytes': quota,
  'expires_at': null,
  'policy_missing': false,
  'used_bytes': used,
  'period': '2026-12',
};

Map<String, FakeMethod> _admin() => {
  ..._base(),
  'cluster.state': (_) => {...clusterJson(initialized: true, servers: 1), 'name': 'Семья'},
  'profile.state': (_) => throw FakeError('not_enrolled', 'no invite accepted'),
  'client.list': (_) => {
    'clients': [
      _person('c-1', 'Мама', 'active', 2, 12400000000, 50000000000),
      _person('c-2', 'Папа', 'active', 1, 3100000000, 0),
      _person('c-3', 'Аня', 'paused', 2, 41800000000, 50000000000),
      _person('c-4', 'Бабушка', 'active', 1, 800000000, 20000000000),
      _person('c-5', 'Гость', 'revoked', 0, 0, 0),
    ],
  },
  'device.list': (_) => {
    'devices': [
      {
        'id': 'd-1',
        'name': 'Телефон',
        'client_id': 'c-1',
        'type': 'app',
        'created_at': '2026-11-01T00:00:00Z',
        'enrolled_at': '2026-11-02T00:00:00Z',
        'allowed': true,
      },
      {
        'id': 'd-2',
        'name': 'Ноутбук',
        'client_id': 'c-1',
        'type': 'app',
        'created_at': _iso(DateTime.now()),
        'invite_expires_at': _iso(DateTime.now().add(const Duration(days: 2))),
        'allowed': true,
      },
      {'id': 'd-3', 'name': 'Роутер дома', 'client_id': 'c-1', 'type': 'router', 'allowed': true},
    ],
  },
  'usage.list': (_) => {
    'period': '2026-12',
    'rows': [
      {'client_id': 'c-1', 'device_id': 'd-1', 'node': 'n1', 'up': 900000000, 'down': 8700000000},
      {'client_id': 'c-1', 'device_id': 'd-3', 'node': 'n1', 'up': 300000000, 'down': 2500000000},
    ],
  },
  'server.list': (_) => {'servers': []},
  'server.add': (r) => {'operation_id': r['operation_id']},
};

Map<String, FakeMethod> _client({String state = 'active', String reason = ''}) => {
  ..._base(),
  'cluster.state': (_) => clusterJson(),
  'profile.state': (_) => _profile(state: state, reason: reason),
};

/// A client with the tunnel up in this app's core (Android) and the link
/// to the server in [link] (`vpn.link`).
Map<String, FakeMethod> _tunnel(String link) {
  final vpn = {
    'state': 'running',
    'mode': 'tun',
    'link': link,
    'stats': {'uplink': 48200000, 'downlink': 912000000},
  };
  return {..._client(), 'vpn.state': (_) => vpn, 'vpn.check': (_) => vpn, 'vpn.monitor': (_) => {}};
}

Future<(FakeTransport, FakePlatform)> _pump(
  WidgetTester tester,
  Map<String, FakeMethod> methods, {
  FakePlatform? platform,
}) async {
  final t = FakeTransport(methods);
  final p = platform ?? FakePlatform(systemVpn: true);
  final c = AppController(core: KvnCore(t), platform: p);
  await c.start();
  c.localeValue.value = const Locale('ru');
  await tester.pumpWidget(
    RepaintBoundary(
      key: _boundary,
      child: KvnApp(controller: c, fontFallback: const ['Symbols']),
    ),
  );
  await tester.pumpAndSettle();
  return (t, p);
}

Future<void> _push(WidgetTester tester, Widget screen, {bool settle = true}) async {
  rootNavigatorKey.currentState!.push(MaterialPageRoute<void>(builder: (_) => screen));
  if (settle) {
    await tester.pumpAndSettle();
  } else {
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
  }
}

/// Every screen: a file name and how to get there.
final _screens = <(String, Future<void> Function(WidgetTester))>[
  ('01-connection-off', (tester) async => _pump(tester, _client())),
  (
    '02-connection-on',
    (tester) async {
      final platform = FakePlatform(systemVpn: true)
        ..vpnStateResponse =
            '{"result":{"state":"running","mode":"tun","stats":{"uplink":48200000,"downlink":912000000}}}';
      await _pump(tester, _client(), platform: platform);
    },
  ),
  ('03-connection-checking', (tester) async => _pump(tester, _tunnel('checking'))),
  ('04-connection-nolink', (tester) async => _pump(tester, _tunnel('down'))),
  (
    '05-connection-paused',
    (tester) async {
      final (_, p) = await _pump(tester, _client(state: 'paused', reason: 'client_paused'));
      p.notice(const VpnNotice('access_lost', state: 'paused', reason: 'client_paused'));
      await tester.pumpAndSettle();
    },
  ),
  (
    '06-welcome',
    (tester) async => _pump(tester, {
      ..._base(),
      'cluster.state': (_) => clusterJson(),
      'profile.state': (_) => throw FakeError('not_enrolled', 'no invite accepted'),
    }),
  ),
  ('07-people', (tester) async => _pump(tester, _admin())),
  (
    '08-person',
    (tester) async {
      await _pump(tester, _admin());
      await tester.tap(find.byKey(const Key('client.Мама')));
      await tester.pumpAndSettle();
    },
  ),
  (
    '09-invite',
    (tester) async {
      await _pump(tester, _admin());
      await _push(
        tester,
        InviteResultScreen(
          deviceName: 'Ноутбук',
          clientName: 'Мама',
          invite: InviteLink.fromJson({
            'device_id': 'd-2',
            'link': testInvite,
            'expires_at': _iso(DateTime.now().add(const Duration(days: 3))),
          }),
        ),
      );
    },
  ),
  (
    '10-add-server',
    (tester) async {
      final (t, _) = await _pump(tester, _admin());
      await _push(tester, const AddServerScreen());
      await tester.enterText(find.byKey(const Key('server.host')), '203.0.113.5');
      await tester.enterText(find.byKey(const Key('server.password')), 'password');
      await tester.tap(find.byKey(const Key('server.start')));
      await tester.pump();
      await tester.pump();
      final id = t.requestsOf('server.add').single['operation_id'] as String;
      void step(String step, String status, [String message = '']) => t.emit('operation.progress', {
        'operation_id': id,
        'step': {'step': step, 'title': step, 'status': status, 'message': message},
      });
      t.emit('operation.started', {'operation_id': id, 'method': 'server.add'});
      step('connect', 'done', 'вход как root');
      step('root-access', 'done');
      step('os', 'done', 'Debian GNU/Linux 12 (bookworm), amd64');
      step('existing', 'skipped');
      step('packages', 'running', 'curl, ca-certificates, nftables');
      t.emit('operation.progress', {
        'operation_id': id,
        'log': 'trusting host key SHA256:Qm9vZ3JhcGhpdGVLZXk1234abcd on first use',
      });
      await tester.pump(const Duration(milliseconds: 500));
      await tester.pump(const Duration(milliseconds: 500));
      // Unfocus the text fields of the form that was there before.
      FocusManager.instance.primaryFocus?.unfocus();
      await tester.pump(const Duration(milliseconds: 500));
    },
  ),
  (
    '11-settings',
    (tester) async {
      await _pump(tester, _admin());
      await tester.tap(find.text('Настройки'));
      await tester.pumpAndSettle();
    },
  ),
];

Future<void> _capture(WidgetTester tester, String path) async {
  final boundary = tester.renderObject<RenderRepaintBoundary>(find.byKey(_boundary));
  await tester.runAsync(() async {
    final image = await boundary.toImage(pixelRatio: _ratio);
    final png = await image.toByteData(format: ui.ImageByteFormat.png);
    image.dispose();
    File(path)
      ..createSync(recursive: true)
      ..writeAsBytesSync(png!.buffer.asUint8List());
  });
}

/// All screens in one picture: a title, the light row and the dark row,
/// each screen at half the resolution of its file.
Future<void> _sheet(WidgetTester tester) async {
  await tester.runAsync(() async {
    const scale = 0.5;
    const gap = 24.0;
    const header = 72.0;
    const label = 40.0;
    final w = _size.width * _ratio * scale;
    final h = _size.height * _ratio * scale;
    final n = _screens.length;
    final width = gap + n * (w + gap);
    final height = header + 2 * (label + h + gap);
    final recorder = ui.PictureRecorder();
    final canvas = Canvas(recorder);
    canvas.drawRect(Rect.fromLTWH(0, 0, width, height), Paint()..color = const Color(0xFF8A8D91));
    void text(String s, Offset at, double size, {FontWeight weight = FontWeight.w500}) {
      final b = ui.ParagraphBuilder(ui.ParagraphStyle(fontFamily: 'Roboto', fontSize: size, fontWeight: weight))
        ..pushStyle(ui.TextStyle(color: const Color(0xFFFFFFFF)))
        ..addText(s);
      final p = b.build()..layout(const ui.ParagraphConstraints(width: 2000));
      canvas.drawParagraph(p, at);
    }

    text('kvn', const Offset(gap, 18), 30, weight: FontWeight.w700);
    for (final (row, mode) in [(0, 'light'), (1, 'dark')]) {
      final top = header + row * (label + h + gap);
      text(mode, Offset(gap, top + 6), 20);
      for (var i = 0; i < n; i++) {
        final name = _screens[i].$1;
        final file = File('$_out/$mode/$name.png');
        final codec = await ui.instantiateImageCodec(file.readAsBytesSync());
        final image = (await codec.getNextFrame()).image;
        final dst = Rect.fromLTWH(gap + i * (w + gap), top + label, w, h);
        canvas.drawImageRect(
          image,
          Rect.fromLTWH(0, 0, image.width.toDouble(), image.height.toDouble()),
          dst,
          Paint()..filterQuality = FilterQuality.medium,
        );
        image.dispose();
        if (row == 0) text(name, Offset(dst.left + 150, top + 8), 16, weight: FontWeight.w400);
      }
    }
    final picture = recorder.endRecording();
    final image = await picture.toImage(width.ceil(), height.ceil());
    final png = await image.toByteData(format: ui.ImageByteFormat.png);
    image.dispose();
    File('$_out/sheet.png').writeAsBytesSync(png!.buffer.asUint8List());
  });
}

void main() {
  setUpAll(_loadFonts);

  for (final b in Brightness.values) {
    final mode = b == Brightness.light ? 'light' : 'dark';
    for (final (name, open) in _screens) {
      testWidgets('$mode $name', (tester) async {
        tester.view.physicalSize = _size * _ratio;
        tester.view.devicePixelRatio = _ratio;
        tester.platformDispatcher.platformBrightnessTestValue = b;
        addTearDown(tester.view.reset);
        addTearDown(tester.platformDispatcher.clearPlatformBrightnessTestValue);
        await open(tester);
        await _capture(tester, '$_out/$mode/$name.png');
        // Drop the app so that the next screen starts afresh.
        await tester.pumpWidget(const SizedBox.shrink());
      }, skip: _out.isEmpty);
    }
  }
  testWidgets('sheet', _sheet, skip: _out.isEmpty);
}
