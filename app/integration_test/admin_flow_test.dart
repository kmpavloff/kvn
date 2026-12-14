// The whole admin flow of the real app against a real node (a Docker
// "VPS", app/tool/it_node.sh): create the network, add the server with
// live steps, add a person and devices, show an invite, accept it in the
// same app, run the test proxy and see traffic, pause and see the reason,
// server status, settings, diagnostics without secrets.
//
// Run (macOS):
//   flutter drive -d macos --driver test_driver/integration_test.dart \
//     --target integration_test/admin_flow_test.dart \
//     --dart-define=KVN_IT_SSH_PORT=... --dart-define=KVN_IT_VLESS_PORT=... \
//     --dart-define=KVN_IT_PASSWORD=...
// Screenshots and the extra invites (for the Android run) go to
// $KVN_IT_OUT.
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:material_ui/material_ui.dart';

import 'helpers.dart';

const _host = String.fromEnvironment('KVN_IT_HOST', defaultValue: '127.0.0.1');
const _sshPort = String.fromEnvironment('KVN_IT_SSH_PORT');
const _vlessPort = String.fromEnvironment('KVN_IT_VLESS_PORT');
const _password = String.fromEnvironment('KVN_IT_PASSWORD');

void main() {
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('admin flow against a real node', (tester) async {
    final app = ItApp(binding);
    await app.start(tester, locale: const Locale('ru'));
    try {
      await _run(tester, app);
    } catch (_) {
      await app.shot(tester, 'zz-failure');
      rethrow;
    } finally {
      app.report();
      await app.cleanUp();
    }
  }, timeout: const Timeout(Duration(minutes: 30)));
}

Future<void> _run(WidgetTester tester, ItApp app) async {
  final sshPort = define('KVN_IT_SSH_PORT', _sshPort);
  final vlessPort = define('KVN_IT_VLESS_PORT', _vlessPort);
  final password = define('KVN_IT_PASSWORD', _password);

  // First launch.
  await waitFor(tester, find.text('У меня есть приглашение'));
  await app.shot(tester, '01-welcome');

  // The network.
  await tapKey(tester, 'welcome.setup');
  await enter(tester, 'cluster.name', 'Семья');
  await app.shot(tester, '02-create-network');
  await tapKey(tester, 'cluster.create');

  // The server.
  await enter(tester, 'server.host', _host);
  await enter(tester, 'server.port', sshPort);
  await enter(tester, 'server.password', password);
  await tapText(tester, 'Дополнительно');
  await settle(tester);
  await enter(tester, 'server.vless', vlessPort);
  await tapKey(tester, 'server.skipUpgrade');
  await app.shot(tester, '03-add-server-form');
  await tapKey(tester, 'server.start');
  final started = DateTime.now();
  final failed = find.byKey(const Key('server.retry'));
  await waitFor(
    tester,
    find.byWidgetPredicate(
      (w) => (w is Text && w.data == 'Устанавливаем сервер') || w.key == const Key('server.retry'),
    ),
  );
  await _failOnRetry(tester, app, failed);
  // A few steps in: the host key was trusted on first use.
  await waitFor(tester, find.byKey(const Key('server.hostkey')), timeout: const Duration(minutes: 2));
  await waitFor(tester, find.text('Установка пакетов'), timeout: const Duration(minutes: 2));
  await settle(tester, const Duration(seconds: 3));
  await app.shot(tester, '04-add-server-progress');
  expect(find.textContaining(password), findsNothing);
  final end = find.byWidgetPredicate(
    (w) => w is Text && (w.data == 'Сервер готов' || w.data == 'Сервер готов (прежняя установка сохранена)'),
  );
  final deadline = DateTime.now().add(const Duration(minutes: 15));
  while (end.evaluate().isEmpty && failed.evaluate().isEmpty) {
    if (DateTime.now().isAfter(deadline)) fail('server.add did not finish');
    await tester.pump(const Duration(milliseconds: 500));
  }
  await settle(tester);
  await app.shot(tester, '05-add-server-result');
  await _failOnRetry(tester, app, failed);
  // The node's xray came from the app bundle, not from GitHub: the
  // progress lines of the xray step say where it was taken from.
  final xrayLines = app.controller.recentEvents
      .where((e) => e.type == 'operation.progress' && e.data['step'] is Map && e.data['step']['step'] == 'xray')
      .map((e) => '${e.data['step']['status']}: ${e.data['step']['message']}')
      .toList();
  app.values['server_add_xray_step'] = xrayLines;
  // macOS: inside the bundle (.../assets/node/xray/); Android: unpacked
  // from the APK (files/node/xray/). A download would say cache/xray.
  expect(xrayLines.any((l) => l.contains('/node/xray/')), isTrue, reason: 'xray from the bundle: $xrayLines');
  app.values['server_add_seconds'] = DateTime.now().difference(started).inSeconds;
  await tapKey(tester, 'server.done');
  await settle(tester);

  // People: empty, then a person with limits.
  await waitFor(tester, find.text('Пока никого нет'));
  await app.shot(tester, '06-people-empty');
  await tapKey(tester, 'clients.addFirst');
  await enter(tester, 'client.name', 'Алиса');
  await enter(tester, 'policy.quota', '50');
  await enter(tester, 'policy.devices', '5');
  await tapKey(tester, 'client.create');
  await waitFor(tester, find.byKey(const Key('device.add')));
  await settle(tester);
  await app.shot(tester, '07-person-card');

  // A device of our app: the invite.
  final invite = await _newInvite(tester, 'Телефон');
  await app.shot(tester, '08-invite');
  expect(invite, startsWith('kvn://i/'));
  await _back(tester);

  // Invites for the Android run (deep link and integration test).
  app.values['android_invite'] = await _newInvite(tester, 'Android');
  await _back(tester);
  app.values['android_link_invite'] = await _newInvite(tester, 'Android (ссылка)');
  await _back(tester);

  // A router: static vless:// config (credentials: no screenshot).
  await tapKey(tester, 'device.add');
  await enter(tester, 'device.name', 'Роутер');
  await tapKey(tester, 'device.type.router');
  await tapKey(tester, 'device.create');
  await waitFor(tester, find.textContaining('vless://'));
  await _back(tester);
  await waitFor(tester, find.byKey(const Key('device.Роутер')));
  await settle(tester);
  await app.shot(tester, '09-person-devices');
  await _back(tester);
  await settle(tester);
  await app.shot(tester, '10-people-list');

  // The same app accepts the invite: admin and client at once.
  await tapText(tester, 'Настройки');
  await tapText(tester, 'У меня есть приглашение');
  await enter(tester, 'invite.link', invite);
  await tapKey(tester, 'invite.continue');
  await waitFor(tester, find.byKey(const Key('invite.accept')));
  await app.shot(tester, '11-invite-confirm');
  await tapKey(tester, 'invite.accept');
  await waitFor(tester, find.text('Доступ есть'), timeout: const Duration(seconds: 60));
  await settle(tester, const Duration(seconds: 2));
  await app.shot(tester, '12-connection');

  // The test proxy carries real traffic; the counters move.
  await tapKey(tester, 'connection.toggle');
  await waitFor(tester, find.text('Выключить прокси'), timeout: const Duration(seconds: 20));
  var status = 0;
  for (var i = 0; i < 10 && status != 204; i++) {
    status =
        await tester.runAsync(() async {
          try {
            return await getThroughProxy('127.0.0.1:10809', 'https://www.google.com/generate_204');
          } catch (_) {
            return 0;
          }
        }) ??
        0;
    if (status != 204) await settle(tester, const Duration(seconds: 2));
  }
  expect(status, 204, reason: 'request through the test proxy');
  await tester.runAsync(() => getThroughProxy('127.0.0.1:10809', 'https://speed.cloudflare.com/__down?bytes=3000000'));
  await settle(tester, const Duration(seconds: 3));
  final down = app.controller.vpn.stats.downlink;
  app.values['proxy_downlink_bytes'] = down;
  expect(down, greaterThan(3000000));
  await app.shot(tester, '13-proxy-running');
  await tapKey(tester, 'connection.toggle');
  await waitFor(tester, find.text('Включить тестовый прокси'));

  // Pause the person: the client side says why.
  await tapText(tester, 'Люди');
  await tapKey(tester, 'client.Алиса');
  await tapKey(tester, 'client.pause');
  await tester.tap(find.descendant(of: find.byType(AlertDialog), matching: find.text('Приостановить')));
  await waitFor(tester, find.byKey(const Key('client.resume')), timeout: const Duration(seconds: 40));
  await settle(tester);
  await app.shot(tester, '14-person-paused');
  await _back(tester);
  await tapText(tester, 'Подключение');
  // The node applies the record a few seconds after the call.
  final reason = find.text('Администратор временно приостановил ваш доступ.');
  for (var i = 0; i < 10 && reason.evaluate().isEmpty; i++) {
    await tapKey(tester, 'connection.refresh');
    await settle(tester, const Duration(seconds: 4));
  }
  expect(reason, findsOneWidget);
  await app.shot(tester, '15-connection-paused');
  await tapText(tester, 'Люди');
  await tapKey(tester, 'client.Алиса');
  await tapKey(tester, 'client.resume');
  await waitFor(tester, find.byKey(const Key('client.pause')), timeout: const Duration(seconds: 40));
  await _back(tester);

  // Server status.
  await tapText(tester, 'Серверы');
  await waitFor(tester, find.byType(ListTile));
  await tester.tap(find.byType(ListTile).first);
  await waitFor(tester, find.text('Сервер работает'), timeout: const Duration(seconds: 40));
  await settle(tester);
  await app.shot(tester, '16-server-status');
  await _back(tester);

  // Settings and diagnostics.
  await tapText(tester, 'Настройки');
  await settle(tester);
  await app.shot(tester, '17-settings');
  await tapKey(tester, 'settings.diagnostics');
  await waitFor(tester, find.byKey(const Key('diagnostics.text')), timeout: const Duration(seconds: 60));
  final diag = selectableText('diagnostics.text');
  expect(diag, isNot(contains(password)));
  expect(diag, isNot(contains('vless://')));
  expect(diag, isNot(contains('kvn://')));
  expect(diag, isNot(contains(invite.substring('kvn://i/'.length))));
  expect(diag, contains('"xray_core"'));
  app.values['diagnostics_bytes'] = diag.length;
  await app.shot(tester, '18-diagnostics');
  await _back(tester);

  // English.
  await tapKey(tester, 'lang.en');
  await settle(tester);
  await tapText(tester, 'Connection');
  await settle(tester);
  await app.shot(tester, '19-connection-en');
}

Future<void> _failOnRetry(WidgetTester tester, ItApp app, Finder failed) async {
  if (failed.evaluate().isEmpty) return;
  await app.shot(tester, '05-add-server-failed');
  final texts = find.byType(Text).evaluate().map((e) => (e.widget as Text).data).whereType<String>().join(' | ');
  app.values['server_add_failure'] = texts;
  final ops = await tester.runAsync(() => app.controller.core.call('operation.list'));
  app.values['operations'] = ops;
  fail('server.add failed: $texts\n$ops');
}

Future<String> _newInvite(WidgetTester tester, String name) async {
  await tapKey(tester, 'device.add');
  await enter(tester, 'device.name', name);
  await tapKey(tester, 'device.create');
  await waitFor(tester, find.byKey(const Key('invite.qr')), timeout: const Duration(seconds: 40));
  await settle(tester);
  return selectableText('invite.text');
}

Future<void> _back(WidgetTester tester) async {
  // pageBack() looks for a Cupertino back button on macOS.
  await tester.tap(find.byType(BackButton).last);
  await settle(tester);
}
