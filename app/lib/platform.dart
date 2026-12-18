import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// App and system information from the platform.
class AppInfo {
  const AppInfo({
    required this.name,
    required this.version,
    required this.build,
    required this.platform,
    required this.os,
    required this.device,
    required this.canScanQr,
    required this.settingsDir,
    this.systemVpn = false,
  });

  factory AppInfo.fromMap(Map<Object?, Object?> m) => AppInfo(
    name: m['name'] as String? ?? '',
    version: m['version'] as String? ?? '',
    build: m['build'] as String? ?? '',
    platform: m['platform'] as String? ?? '',
    os: m['os'] as String? ?? '',
    device: m['device'] as String? ?? '',
    canScanQr: m['canScanQr'] == true,
    settingsDir: m['settingsDir'] as String? ?? '',
    systemVpn: m['systemVpn'] == true,
  );

  /// The display name (kept by the platform: Android strings.xml, macOS
  /// AppInfo.xcconfig).
  final String name;
  final String version;
  final String build;

  /// `android` or `macos`.
  final String platform;
  final String os;
  final String device;

  /// A camera QR scanner exists (Android).
  final bool canScanQr;

  /// A private directory for the UI's own settings.
  final String settingsDir;

  /// The platform has a usable system VPN module (Android's VpnService;
  /// on macOS the packet tunnel extension, in builds signed with its
  /// entitlement): the connect button starts it. Without it the button
  /// starts the engine's local proxy, the "test mode".
  final bool systemVpn;
}

/// Why the system VPN stopped by itself ("kvn/vpn" notice).
class VpnNotice {
  const VpnNotice(this.code, {this.state = '', this.reason = ''});

  factory VpnNotice.fromMap(Map<Object?, Object?> m) =>
      VpnNotice(m['code'] as String? ?? '', state: m['state'] as String? ?? '', reason: m['reason'] as String? ?? '');

  /// `access_lost` (the node says there is no access; [state] and
  /// [reason] as in the profile), `vpn_revoked` (the system gave the VPN
  /// to another app, the permission was withdrawn, or the VPN was turned
  /// off in the system settings), `vpn_failed` (macOS: the extension
  /// stopped with an error), or the error code of a start without the UI
  /// (Android: Always-on, restart): `not_enrolled`, `access_denied`,
  /// `vpn_permission_denied`, ...
  final String code;
  final String state;
  final String reason;
}

/// A file the user picked: text, or the content of a QR code in an image.
class PickedFile {
  const PickedFile(this.kind, this.text);

  /// `text`, `image`, `too_large` or `error`.
  final String kind;

  /// The text, or the QR content (null if no QR code was found).
  final String? text;
}

/// What the UI needs from the system besides the core ("kvn/platform").
abstract class PlatformServices {
  Future<AppInfo> appInfo();

  /// Lets the user pick a file; null if cancelled. A text file larger
  /// than [maxBytes] (0: the platform's default, 64 KiB) is `too_large`.
  Future<PickedFile?> pickFile({int maxBytes = 0});

  /// Scans a QR code with the camera (only if [AppInfo.canScanQr]); null
  /// if cancelled.
  Future<String?> scanQr(String prompt);

  Future<void> shareText(String text, {String? subject, String? title});

  /// Lets the user save text into a file; false if cancelled or failed.
  Future<bool> saveText(String fileName, String text, {String mimeType = 'text/plain'});

  /// Takes the kvn:// link the system opened the app with, if any.
  Future<String?> takeLink();

  /// Fires when a link is waiting for [takeLink].
  Stream<void> get linkAvailable;

  /// Starts the system VPN (only if [AppInfo.systemVpn]): asks for the
  /// permission when needed, then answers like `vpn.start` — a response
  /// envelope (JSON) with the VPN state or an error.
  Future<String> vpnConnect();

  /// Stops the system VPN; a `vpn.stop` response envelope.
  Future<String> vpnDisconnect();

  /// The system VPN stopped by itself.
  Stream<VpnNotice> get vpnNotices;

  /// The system VPN's state as a `vpn.state` response envelope, where the
  /// engine runs outside the app's core (macOS: in the packet tunnel
  /// extension); null where the core's own `vpn.state` tells it (Android).
  Future<String?> vpnState();

  /// State changes and traffic counters of the system VPN (`vpn.state`
  /// results), where the engine runs outside the app's core (macOS).
  /// [VpnState.warning] `routes_overridden`: the system sends traffic
  /// past the tunnel (another VPN's routes win).
  Stream<Map<String, dynamic>> get vpnStatus;

  /// The app's language as the platform keeps it for its own texts
  /// (Android: the VPN's notifications, also while the UI is not running;
  /// on Android 13+ it is the system's per-app language, which the
  /// system settings can change too): a language code, '' for the
  /// system's, or null if the platform keeps none (never set; macOS).
  Future<String?> appLanguage();

  /// Tells the platform the app's language ('' = the system's).
  Future<void> setAppLanguage(String code);
}

/// A platform whose system VPN runs outside the app's core (macOS: the
/// packet tunnel extension) and has to be told the user's server choice.
/// Separate from [PlatformServices], so platforms without one (and test
/// stand-ins) need not implement it.
abstract interface class VpnServerSelector {
  /// Tells the system VPN the choice: '' automatic, else the server's ID
  /// (`vpn.select`). Answers a `vpn.state`-like envelope, or null where
  /// there is no such VPN (Android: the core runs the engine and knows
  /// the choice).
  Future<String?> vpnSelect(String server);
}

/// An app installed on the device that the user can send around the VPN
/// or through it (Android: apps with a home screen icon).
@immutable
class InstalledApp {
  const InstalledApp({required this.package, required this.label});

  final String package;
  final String label;
}

/// Per-app split tunnelling from the platform (Android, docs/M5.md 10.1):
/// the apps to choose from, their icons, and whether the system blocks
/// connections without VPN. Separate from [PlatformServices], so platforms
/// without it (macOS) and test stand-ins need not implement it.
abstract interface class AppSelector {
  /// The apps with a home screen icon, sorted by name (not the app
  /// itself); without icons.
  Future<List<InstalledApp>> installedApps();

  /// The icon of [package] as PNG, about [size] pixels square; null if
  /// there is none (e.g. uninstalled). Drawn by the platform off the UI
  /// thread.
  Future<Uint8List?> appIcon(String package, int size);

  /// Whether "Block connections without VPN" is on for this VPN; null
  /// while not known (the VPN has not run yet).
  Future<bool?> vpnLockdown();
}

class ChannelPlatformServices implements PlatformServices, VpnServerSelector, AppSelector {
  ChannelPlatformServices([
    this._channel = const MethodChannel('kvn/platform'),
    this._vpn = const MethodChannel('kvn/vpn'),
  ]) {
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'linkAvailable') _links.add(null);
      return null;
    });
    _vpn.setMethodCallHandler((call) async {
      if (call.method == 'notice' && call.arguments is Map) {
        _notices.add(VpnNotice.fromMap(call.arguments as Map<Object?, Object?>));
      } else if (call.method == 'status' && call.arguments is Map) {
        _status.add(_jsonMap(call.arguments as Map<Object?, Object?>));
      }
      return null;
    });
  }

  final MethodChannel _channel;
  final MethodChannel _vpn;
  final _links = StreamController<void>.broadcast();
  final _notices = StreamController<VpnNotice>.broadcast();
  final _status = StreamController<Map<String, dynamic>>.broadcast();

  static Map<String, dynamic> _jsonMap(Map<Object?, Object?> m) => {
    for (final e in m.entries) '${e.key}': e.value is Map ? _jsonMap(e.value as Map<Object?, Object?>) : e.value,
  };

  @override
  Future<AppInfo> appInfo() async =>
      AppInfo.fromMap(await _channel.invokeMethod<Map<Object?, Object?>>('appInfo') ?? const {});

  @override
  Future<PickedFile?> pickFile({int maxBytes = 0}) async {
    final m = await _channel.invokeMethod<Map<Object?, Object?>>('pickFile', {if (maxBytes > 0) 'maxBytes': maxBytes});
    if (m == null) return null;
    return PickedFile(m['kind'] as String? ?? 'error', m['text'] as String?);
  }

  @override
  Future<String?> scanQr(String prompt) => _channel.invokeMethod<String>('scanQr', {'prompt': prompt});

  @override
  Future<void> shareText(String text, {String? subject, String? title}) =>
      _channel.invokeMethod('shareText', {'text': text, 'subject': subject, 'title': title});

  @override
  Future<bool> saveText(String fileName, String text, {String mimeType = 'text/plain'}) async =>
      await _channel.invokeMethod<bool>('saveText', {'fileName': fileName, 'text': text, 'mimeType': mimeType}) ??
      false;

  @override
  Future<String?> takeLink() => _channel.invokeMethod<String>('takeLink');

  @override
  Stream<void> get linkAvailable => _links.stream;

  @override
  Future<String> vpnConnect() async =>
      await _vpn.invokeMethod<String>('connect') ?? '{"error":{"code":"internal","message":"empty bridge response"}}';

  @override
  Future<String> vpnDisconnect() async =>
      await _vpn.invokeMethod<String>('disconnect') ??
      '{"error":{"code":"internal","message":"empty bridge response"}}';

  @override
  Stream<VpnNotice> get vpnNotices => _notices.stream;

  @override
  Future<String?> vpnState() async {
    try {
      return await _vpn.invokeMethod<String>('state');
    } on MissingPluginException {
      return null; // Android: the core knows.
    }
  }

  @override
  Future<String?> vpnSelect(String server) async {
    try {
      return await _vpn.invokeMethod<String>('select', {'server': server});
    } on MissingPluginException {
      return null;
    }
  }

  @override
  Stream<Map<String, dynamic>> get vpnStatus => _status.stream;

  @override
  Future<List<InstalledApp>> installedApps() async {
    final list = await _channel.invokeMethod<List<Object?>>('installedApps') ?? const [];
    return [
      for (final x in list.whereType<Map<Object?, Object?>>())
        InstalledApp(package: x['package'] as String? ?? '', label: x['label'] as String? ?? ''),
    ]..removeWhere((a) => a.package.isEmpty);
  }

  @override
  Future<Uint8List?> appIcon(String package, int size) =>
      _channel.invokeMethod<Uint8List>('appIcon', {'package': package, 'size': size});

  @override
  Future<bool?> vpnLockdown() async {
    try {
      return await _vpn.invokeMethod<bool>('lockdown');
    } on MissingPluginException {
      return null;
    }
  }

  @override
  Future<String?> appLanguage() async {
    try {
      return await _channel.invokeMethod<String>('appLanguage');
    } on MissingPluginException {
      return null;
    }
  }

  @override
  Future<void> setAppLanguage(String code) async {
    try {
      await _channel.invokeMethod<void>('setAppLanguage', {'code': code});
    } on MissingPluginException {
      // The platform keeps no language of its own.
    }
  }
}
