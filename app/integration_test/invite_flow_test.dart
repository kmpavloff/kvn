// The client flow of the real app (Android emulator or macOS): first
// launch, accept an invite issued by the admin flow
// (--dart-define=KVN_IT_INVITE=kvn://i/...), the connection screen, the
// test proxy with real traffic.
//
// On the emulator the node's published port is reached through
// `adb reverse tcp:PORT tcp:PORT` (the invite says 127.0.0.1).
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:material_ui/material_ui.dart';

import 'helpers.dart';

const _invite = String.fromEnvironment('KVN_IT_INVITE');

void main() {
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('accept an invite and carry traffic', (tester) async {
    final invite = define('KVN_IT_INVITE', _invite);
    final app = ItApp(binding);
    await app.start(tester, locale: const Locale('ru'));
    try {
      await waitFor(tester, find.text('У меня есть приглашение'));
      await app.shot(tester, 'a1-welcome');
      await tapKey(tester, 'welcome.invite');
      await settle(tester);
      await app.shot(tester, 'a2-invite-input');
      await enter(tester, 'invite.link', invite);
      await tapKey(tester, 'invite.continue');
      await waitFor(tester, find.byKey(const Key('invite.accept')));
      await app.shot(tester, 'a3-invite-confirm');
      await tapKey(tester, 'invite.accept');
      await waitFor(tester, find.text('Доступ есть'), timeout: const Duration(seconds: 60));
      await settle(tester, const Duration(seconds: 2));
      // A client-only app: no admin screens.
      expect(find.text('Серверы'), findsOneWidget); // the row label on the connection card
      expect(find.text('Люди'), findsNothing);
      await app.shot(tester, 'a4-connection');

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
      await tester.runAsync(
        () => getThroughProxy('127.0.0.1:10809', 'https://speed.cloudflare.com/__down?bytes=2000000'),
      );
      await settle(tester, const Duration(seconds: 3));
      app.values['proxy_downlink_bytes'] = app.controller.vpn.stats.downlink;
      expect(app.controller.vpn.stats.downlink, greaterThan(2000000));
      await app.shot(tester, 'a5-proxy-running');
      await tapKey(tester, 'connection.toggle');
      await waitFor(tester, find.text('Включить тестовый прокси'));
      await tapKey(tester, 'connection.refresh');
      await settle(tester, const Duration(seconds: 5));
      await app.shot(tester, 'a6-after-refresh');
    } catch (_) {
      await app.shot(tester, 'zz-failure');
      rethrow;
    } finally {
      app.report();
      await app.cleanUp();
    }
  }, timeout: const Timeout(Duration(minutes: 10)));
}
