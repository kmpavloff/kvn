// The admin keys (admin.list, admin.revoke): the root and this device
// marked, revocation only by the main administrator, with the "wrong
// hands" choice (discard) explained, and a plain note that a second admin
// device cannot be set up yet.
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

const _root = '088fac5a9ab987f7';
const _other = '5c0ffee15bad1dea';
const _gone = '0ddba11cafe0babe';
const _me = 'feedface12345678';

Future<FakeTransport> _open(WidgetTester tester, {required bool root, Map<String, FakeMethod> extra = const {}}) async {
  var revoked = false;
  final t = FakeTransport({
    'vpn.state': (_) => {'state': 'stopped'},
    'core.version': (_) => {'version': '0.1.0-dev', 'xray_core': '26.11.9', 'xray_node': '26.11.9', 'api': 1},
    'profile.state': (_) => throw FakeError('not_enrolled', 'no invite accepted'),
    'client.list': (_) => {'clients': []},
    'server.list': (_) => {'servers': []},
    'cluster.state': (_) => {
      ...clusterJson(initialized: true, servers: 1),
      'root': root,
      'admin_key': root ? _root : _me,
    },
    'admin.list': (_) => {
      'admins': [
        {'id': _root, 'root': true, 'revoked': false, 'self': root},
        {'id': _gone, 'root': false, 'revoked': true, 'self': false},
        {'id': _other, 'root': false, 'revoked': revoked, 'self': false},
        if (!root) {'id': _me, 'root': false, 'revoked': false, 'self': true},
      ],
    },
    'admin.revoke': (r) {
      revoked = true;
      return {
        'key': r['key'],
        'discard': r['discard'],
        'records': ['client/c-1', 'device/d-1'],
      };
    },
    ...extra,
  });
  final c = AppController(core: KvnCore(t), platform: FakePlatform());
  await c.start();
  c.localeValue.value = const Locale('en');
  await tester.pumpWidget(KvnApp(controller: c));
  await tester.pumpAndSettle();
  await tester.tap(find.text('Settings'));
  await tester.pumpAndSettle();
  final f = find.byKey(const Key('settings.admins'));
  await tester.ensureVisible(f);
  await tester.pumpAndSettle();
  await tester.tap(f);
  await tester.pumpAndSettle();
  return t;
}

void main() {
  testWidgets('the main administrator sees every key and revokes another, keeping what it did', (tester) async {
    final t = await _open(tester, root: true);
    expect(find.text('Main administrator'), findsOneWidget);
    expect(find.text('Administrator'), findsNWidgets(2));
    expect(find.text('This device'), findsOneWidget);
    expect(find.text('Revoked'), findsOneWidget);
    expect(find.byKey(const Key('admins.secondDevice')), findsOneWidget);
    // Revocable: only the other live key; not the root, this device or a
    // revoked one.
    expect(find.byKey(const Key('admin.revoke.$_other')), findsOneWidget);
    expect(find.byKey(const Key('admin.revoke.$_root')), findsNothing);
    expect(find.byKey(const Key('admin.revoke.$_gone')), findsNothing);
    // Revoked keys come last.
    expect(
      tester.getTopLeft(find.byKey(const Key('admin.$_gone'))).dy,
      greaterThan(tester.getTopLeft(find.byKey(const Key('admin.$_other'))).dy),
    );

    // Cancel: nothing sent.
    await tester.tap(find.byKey(const Key('admin.revoke.$_other')));
    await tester.pumpAndSettle();
    expect(find.text('Revoke this administrator?'), findsOneWidget);
    expect(find.textContaining(_other), findsWidgets);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(t.requestsOf('admin.revoke'), isEmpty);

    await tester.tap(find.byKey(const Key('admin.revoke.$_other')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('admin.revokeConfirm')));
    await tester.pumpAndSettle();
    expect(t.requestsOf('admin.revoke').single, {'key': _other, 'discard': false});
    expect(find.text('Administrator revoked. Changes taken over by this device: 2'), findsOneWidget);
    expect(t.requestsOf('admin.list'), hasLength(2));
    expect(find.text('Revoked'), findsNWidgets(2));
    expect(find.byKey(const Key('admin.revoke.$_other')), findsNothing);
  });

  testWidgets('wrong hands: the revocation undoes what the key did', (tester) async {
    final t = await _open(tester, root: true);
    await tester.tap(find.byKey(const Key('admin.revoke.$_other')));
    await tester.pumpAndSettle();
    expect(find.textContaining('devices it added stop working'), findsOneWidget);
    await tester.tap(find.byKey(const Key('admin.revokeDiscard')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('admin.revokeConfirm')));
    await tester.pumpAndSettle();
    expect(t.requestsOf('admin.revoke').single, {'key': _other, 'discard': true});
    expect(find.text('Administrator revoked. Changes undone: 2'), findsOneWidget);
  });

  testWidgets('another administrator sees the keys but cannot revoke', (tester) async {
    await _open(tester, root: false);
    expect(find.byKey(const Key('admin.revoke.$_other')), findsNothing);
    expect(find.byKey(const Key('admin.revoke.$_root')), findsNothing);
    expect(find.byKey(const Key('admin.revoke.$_me')), findsNothing);
    expect(find.text('This device'), findsOneWidget);
    expect(find.text('Only the main administrator can revoke keys.'), findsOneWidget);
  });

  testWidgets('a refused revocation is said plainly and changes nothing', (tester) async {
    final t = await _open(
      tester,
      root: true,
      extra: {'admin.revoke': (_) => throw FakeError('already_revoked', 'admin key is already revoked')},
    );
    await tester.tap(find.byKey(const Key('admin.revoke.$_other')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('admin.revokeConfirm')));
    await tester.pumpAndSettle();
    expect(t.requestsOf('admin.revoke'), hasLength(1));
    expect(find.text('This key is already revoked.'), findsOneWidget);
    expect(t.requestsOf('admin.list'), hasLength(1));
  });
}
