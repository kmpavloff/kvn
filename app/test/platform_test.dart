import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/platform.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const vpn = MethodChannel('kvn/vpn');
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() => messenger.setMockMethodCallHandler(vpn, null));

  Future<void> fromPlatform(String method, Object? args) => messenger.handlePlatformMessage(
    'kvn/vpn',
    const StandardMethodCodec().encodeMethodCall(MethodCall(method, args)),
    (_) {},
  );

  test('macOS status pushes arrive as JSON maps, nested maps included', () async {
    final p = ChannelPlatformServices();
    final got = <Map<String, dynamic>>[];
    final sub = p.vpnStatus.listen(got.add);
    await fromPlatform('status', {
      'state': 'running',
      'mode': 'tun',
      'stats': {'uplink': 1, 'downlink': 2},
      'warning': 'routes_overridden',
    });
    await fromPlatform('notice', {'code': 'vpn_failed', 'state': '', 'reason': ''});
    await sub.cancel();
    expect(got, hasLength(1));
    expect(got.single['state'], 'running');
    expect((got.single['stats'] as Map<String, dynamic>)['downlink'], 2);
    expect(got.single['warning'], 'routes_overridden');
  });

  test('vpnState: the envelope on macOS, null where the platform lacks it (Android)', () async {
    final p = ChannelPlatformServices();
    messenger.setMockMethodCallHandler(vpn, (call) async => call.method == 'state' ? '{"result":{"state":"running"}}' : null);
    expect(await p.vpnState(), '{"result":{"state":"running"}}');
    messenger.setMockMethodCallHandler(vpn, (call) async => throw MissingPluginException());
    expect(await p.vpnState(), isNull);
  });
}
