// Android 15 draws apps edge to edge: the status bar, the navigation bar
// and display cutouts lie over the app. These tests pump the main screens
// with such insets and check that no text and nothing to press lies under
// them, at the top of each screen and scrolled to its end.
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

/// A phone in portrait: status bar on top, gesture bar below.
const _portrait = (size: Size(400, 640), padding: EdgeInsets.fromLTRB(0, 40, 0, 30));

/// The same phone in landscape: the cutout on the left.
const _landscape = (size: Size(800, 400), padding: EdgeInsets.fromLTRB(48, 24, 0, 20));

Future<FakeTransport> _pump(
  WidgetTester tester,
  ({Size size, EdgeInsets padding}) device,
  Map<String, FakeMethod> methods, {
  FakePlatform? platform,
}) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = device.size;
  final p = device.padding;
  tester.view.padding = FakeViewPadding(left: p.left, top: p.top, right: p.right, bottom: p.bottom);
  tester.view.viewPadding = FakeViewPadding(left: p.left, top: p.top, right: p.right, bottom: p.bottom);
  addTearDown(tester.view.reset);
  final t = FakeTransport({
    'vpn.state': (_) => {'state': 'stopped'},
    'vpn.monitor': (_) => {},
    'core.version': (_) => {'version': '0.1.0-dev', 'xray_core': '26.11.9', 'xray_node': '26.11.9', 'api': 1},
    ...methods,
  });
  final c = AppController(core: KvnCore(t), platform: platform ?? FakePlatform());
  await c.start();
  c.localeValue.value = const Locale('en');
  await tester.pumpWidget(KvnApp(controller: c));
  await tester.pumpAndSettle();
  return t;
}

bool _interactive(Widget w) =>
    w is InkWell ||
    w is ButtonStyleButton ||
    w is IconButton ||
    w is EditableText ||
    w is Checkbox ||
    w is Radio ||
    w is Switch ||
    w is SegmentedButton;

/// Fails if a visible text, icon or control lies (partly) in the system
/// insets. A widget inside a scroll view counts only as far as it is
/// inside the view's viewport (the rest is clipped, not drawn).
void _expectClear(WidgetTester tester, ({Size size, EdgeInsets padding}) device, String where) {
  final screen = Offset.zero & device.size;
  final safe = device.padding.deflateRect(screen);
  final found = [...find.byType(RichText).evaluate(), ...find.byWidgetPredicate(_interactive).evaluate()];
  expect(found, isNotEmpty, reason: where);
  final bad = <String>[];
  for (final e in found) {
    final box = e.renderObject;
    if (box is! RenderBox || !box.hasSize || !box.attached) continue;
    var r = box.localToGlobal(Offset.zero) & box.size;
    final scrollable = Scrollable.maybeOf(e);
    final vp = scrollable?.context.findRenderObject();
    if (vp is RenderBox && vp.hasSize) r = r.intersect(vp.localToGlobal(Offset.zero) & vp.size);
    r = r.intersect(screen);
    if (r.width <= 0.5 || r.height <= 0.5) continue; // off screen or clipped away
    const slack = 0.5;
    if (r.left < safe.left - slack ||
        r.top < safe.top - slack ||
        r.right > safe.right + slack ||
        r.bottom > safe.bottom + slack) {
      final w = e.widget;
      final label = w is RichText ? '"${w.text.toPlainText()}"' : w.runtimeType.toString();
      bad.add('$label at $r');
    }
  }
  expect(bad, isEmpty, reason: '$where: under the system bars or a cutout (safe area $safe)');
}

/// Checks the screen as it is and scrolled to the end of every list.
Future<void> _check(WidgetTester tester, ({Size size, EdgeInsets padding}) device, String where) async {
  _expectClear(tester, device, '$where (top)');
  final lists = find.byWidgetPredicate((w) => w is Scrollable && w.axisDirection == AxisDirection.down);
  if (lists.evaluate().isEmpty) return;
  for (var i = 0; i < lists.evaluate().length; i++) {
    await tester.drag(lists.at(i), const Offset(0, -5000), warnIfMissed: false);
    await tester.pumpAndSettle();
  }
  _expectClear(tester, device, '$where (scrolled to the end)');
}

Map<String, FakeMethod> _client({Map<String, Object?>? vpn}) => {
  'cluster.state': (_) => clusterJson(),
  'profile.state': (_) => profileJson(),
  if (vpn != null) 'vpn.state': (_) => vpn,
  if (vpn != null) 'vpn.check': (_) => vpn,
};

Map<String, FakeMethod> _admin() => {
  'cluster.state': (_) => clusterJson(initialized: true, servers: 1),
  'profile.state': (_) => profileJson(),
  'client.list': (_) => {
    'clients': [
      for (final n in ['alice', 'bob', 'carol', 'dave', 'erin', 'frank'])
        {
          'id': 'c-$n',
          'name': n,
          'status': 'active',
          'devices': 1,
          'max_devices': 3,
          'quota_bytes': 0,
          'expires_at': null,
          'policy_missing': false,
          'used_bytes': 1000,
          'period': '2026-12',
        },
    ],
  },
  'server.list': (_) => {
    'servers': [
      {
        'name': 'vps1',
        'host': '203.0.113.5',
        'ssh_port': 22,
        'node_id': 'n1',
        'status': 'active',
        'address': '203.0.113.5',
        'vless_port': 443,
        'sni': 'www.samsung.com',
        'host_key': 'SHA256:x',
      },
    ],
  },
};

void main() {
  for (final (name, device) in [('portrait', _portrait), ('landscape', _landscape)]) {
    group(name, () {
      testWidgets('welcome and invite', (tester) async {
        await _pump(tester, device, {'cluster.state': (_) => clusterJson(), 'profile.state': notEnrolledFake});
        await _check(tester, device, 'welcome');
        await tester.ensureVisible(find.byKey(const Key('welcome.invite')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('welcome.invite')));
        await tester.pumpAndSettle();
        await _check(tester, device, 'invite');
      });

      testWidgets('connection, VPN on without a link to the server', (tester) async {
        await _pump(
          tester,
          device,
          _client(vpn: {'state': 'running', 'mode': 'tun', 'link': 'down'}),
          platform: FakePlatform(systemVpn: true),
        );
        expect(find.byKey(const Key('connection.nolink')), findsOneWidget);
        await _check(tester, device, 'connection');
        await tester.tap(find.byTooltip('Settings'));
        await tester.pumpAndSettle();
        await _check(tester, device, 'settings');
      });

      testWidgets('connection with split tunnelling, and what goes through the VPN', (tester) async {
        final routing = FakeRouting(
          mode: 'except',
          rules: [
            {'entry': 'bank.example.ru', 'action': 'direct'},
          ],
        );
        await _pump(tester, device, {
          ..._client(vpn: {'state': 'running', 'mode': 'tun', 'link': 'up'}),
          ...routing.methods(),
        }, platform: FakePlatform(systemVpn: true));
        expect(find.text('VPN is on · some traffic goes direct'), findsOneWidget);
        await _check(tester, device, 'connection with split tunnelling');
        await tester.ensureVisible(find.byKey(const Key('connection.routing')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('connection.routing')));
        await tester.pumpAndSettle();
        await _check(tester, device, 'what goes through the VPN');
      });

      testWidgets('apps (Android), with the apply bar', (tester) async {
        final apps = FakeApps(mode: 'exclude', packages: ['org.example.bank']);
        await _pump(
          tester,
          device,
          {
            ..._client(vpn: {'state': 'running', 'mode': 'tun', 'link': 'up'}),
            ...FakeRouting().methods(),
            ...apps.methods(),
          },
          platform: FakePlatform(systemVpn: true, platformName: 'android')..lockdown = true,
        );
        await tester.ensureVisible(find.byKey(const Key('connection.routing')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('connection.routing')));
        await tester.pumpAndSettle();
        await tester.ensureVisible(find.byKey(const Key('routing.apps')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('routing.apps')));
        await tester.pumpAndSettle();
        await tester.ensureVisible(find.byKey(const Key('apps.mode.only')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('apps.mode.only')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('apps.reconnect')), findsOneWidget);
        await _check(tester, device, 'apps');
      });

      testWidgets('admin screens', (tester) async {
        await _pump(tester, device, _admin());
        await _check(tester, device, 'connection tab');
        await tester.tap(find.text('People'));
        await tester.pumpAndSettle();
        await _check(tester, device, 'people');
        await tester.tap(find.text('Servers').last);
        await tester.pumpAndSettle();
        await _check(tester, device, 'servers');
        await tester.tap(find.text('Settings').last);
        await tester.pumpAndSettle();
        await _check(tester, device, 'settings tab');
      });
    });
  }
}

Map<String, Object?> notEnrolledFake(Map<String, dynamic> _) => throw FakeError('not_enrolled', 'no invite accepted');
