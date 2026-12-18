import 'dart:convert';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/rendering.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kvn_app/app.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/core/transport.dart';
import 'package:kvn_app/platform.dart';
import 'package:kvn_app/state/app_controller.dart';
import 'package:material_ui/material_ui.dart';

/// The real app (real core over the platform channels) in a separate data
/// directory, with screenshots and values reported to the driver.
class ItApp {
  ItApp(this.binding);

  final IntegrationTestWidgetsFlutterBinding binding;
  final _shotKey = GlobalKey();
  final Map<String, String> _shots = {};
  final Map<String, Object?> values = {};
  late AppController controller;

  Future<void> start(WidgetTester tester, {required Locale locale}) async {
    controller = AppController(core: KvnCore(ChannelTransport()), platform: _TestModePlatform(ChannelPlatformServices()));
    final dataDir = 'it-${DateTime.now().millisecondsSinceEpoch}';
    await controller.start(dataDir: dataDir);
    expect(controller.bootError, isNull, reason: '${controller.bootError}');
    expect(controller.baseDir, endsWith('kvn-$dataDir'));
    controller.localeValue.value = locale;
    await tester.pumpWidget(
      RepaintBoundary(
        key: _shotKey,
        child: KvnApp(controller: controller),
      ),
    );
    await settle(tester);
  }

  /// Captures the app as a PNG for the driver.
  Future<void> shot(WidgetTester tester, String name) async {
    await tester.pump(const Duration(milliseconds: 300));
    final boundary = _shotKey.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    final png = await tester.runAsync(() async {
      final image = await boundary.toImage(pixelRatio: 2);
      final data = await image.toByteData(format: ui.ImageByteFormat.png);
      image.dispose();
      return data!.buffer.asUint8List();
    });
    _shots[name] = base64Encode(png!);
    binding.reportData = {'screenshots': _shots, 'values': values};
  }

  void report() => binding.reportData = {'screenshots': _shots, 'values': values};

  /// Deletes the test's data directory (inside the app's container).
  Future<void> cleanUp() async {
    try {
      await controller.core.call('vpn.stop');
    } catch (_) {}
    if (controller.baseDir.contains('/kvn-it-')) {
      await Directory(controller.baseDir).delete(recursive: true);
    }
  }
}

/// The real platform, but the connect button runs the test proxy on every
/// platform: these tests check traffic from inside the app, and on Android
/// the app is excluded from its own system VPN (KvnVpnService), so its
/// requests could not show that the tunnel works; on macOS the system VPN
/// needs the user's consent and a signed build. The system VPN is checked
/// from outside the app (docs/M2.md, section 7; app/tool/macos_vpn_check.sh).
class _TestModePlatform implements PlatformServices {
  _TestModePlatform(this._p);

  final PlatformServices _p;

  @override
  Future<AppInfo> appInfo() async {
    final i = await _p.appInfo();
    return AppInfo(
      name: i.name,
      version: i.version,
      build: i.build,
      platform: i.platform,
      os: i.os,
      device: i.device,
      canScanQr: i.canScanQr,
      settingsDir: i.settingsDir,
    );
  }

  @override
  Future<PickedFile?> pickFile({int maxBytes = 0}) => _p.pickFile(maxBytes: maxBytes);

  @override
  Future<String?> scanQr(String prompt) => _p.scanQr(prompt);

  @override
  Future<void> shareText(String text, {String? subject, String? title}) =>
      _p.shareText(text, subject: subject, title: title);

  @override
  Future<bool> saveText(String fileName, String text, {String mimeType = 'text/plain'}) =>
      _p.saveText(fileName, text, mimeType: mimeType);

  @override
  Future<String?> takeLink() => _p.takeLink();

  @override
  Stream<void> get linkAvailable => _p.linkAvailable;

  @override
  Future<String> vpnConnect() => _p.vpnConnect();

  @override
  Future<String> vpnDisconnect() => _p.vpnDisconnect();

  @override
  Stream<VpnNotice> get vpnNotices => _p.vpnNotices;

  @override
  Future<String?> vpnState() => _p.vpnState();

  @override
  Stream<Map<String, dynamic>> get vpnStatus => _p.vpnStatus;

  // The tests' data is separate from the app's; so is their language: the
  // installed app's native language stays as it is.
  @override
  Future<String?> appLanguage() async => null;

  @override
  Future<void> setAppLanguage(String code) async {}
}

/// Pumps frames for a while (the real core answers asynchronously).
Future<void> settle(WidgetTester tester, [Duration d = const Duration(milliseconds: 800)]) async {
  final end = DateTime.now().add(d);
  while (DateTime.now().isBefore(end)) {
    await tester.pump(const Duration(milliseconds: 100));
  }
}

/// Pumps until [finder] finds something, or fails after [timeout].
Future<void> waitFor(WidgetTester tester, Finder finder, {Duration timeout = const Duration(seconds: 60)}) async {
  final end = DateTime.now().add(timeout);
  while (finder.evaluate().isEmpty) {
    if (DateTime.now().isAfter(end)) {
      fail('timed out waiting for $finder');
    }
    await tester.pump(const Duration(milliseconds: 250));
  }
  await tester.pump(const Duration(milliseconds: 250));
}

Future<void> tapKey(WidgetTester tester, String key) async {
  final f = find.byKey(Key(key));
  await waitFor(tester, f);
  await tester.ensureVisible(f);
  await tester.pump(const Duration(milliseconds: 200));
  await tester.tap(f);
  await tester.pump(const Duration(milliseconds: 300));
}

Future<void> tapText(WidgetTester tester, String text) async {
  final f = find.text(text).last;
  await waitFor(tester, find.text(text));
  await tester.ensureVisible(f);
  await tester.pump(const Duration(milliseconds: 200));
  await tester.tap(f);
  await tester.pump(const Duration(milliseconds: 300));
}

Future<void> enter(WidgetTester tester, String key, String text) async {
  final f = find.byKey(Key(key));
  await waitFor(tester, f);
  await tester.ensureVisible(f);
  await tester.enterText(f, text);
  await tester.pump(const Duration(milliseconds: 200));
}

/// GET through the app's local HTTP proxy; returns the status code.
Future<int> getThroughProxy(String proxy, String url) async {
  final client = HttpClient()..findProxy = (_) => 'PROXY $proxy';
  try {
    final req = await client.getUrl(Uri.parse(url)).timeout(const Duration(seconds: 20));
    final resp = await req.close().timeout(const Duration(seconds: 30));
    await resp.drain<void>();
    return resp.statusCode;
  } finally {
    client.close(force: true);
  }
}

/// A --dart-define value; fails the test if missing.
String define(String name, String value) {
  if (value.isEmpty) fail('missing --dart-define=$name');
  return value;
}

/// The text of a SelectableText by key.
String selectableText(String key) => (find.byKey(Key(key)).evaluate().single.widget as SelectableText).data ?? '';
