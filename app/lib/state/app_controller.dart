import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/widgets.dart';

import '../core/kvn_core.dart';
import '../core/transport.dart';
import '../core/models.dart';
import '../platform.dart';

enum BootPhase { starting, ready, failed }

/// Local proxy of the test mode: the connect button starts it on
/// platforms without the system VPN module ([AppInfo.systemVpn]).
const proxySocks = '127.0.0.1:10808';
const proxyHttp = '127.0.0.1:10809';

/// App-wide state: what the core says about this app (cluster, profile,
/// VPN) plus the UI's own settings. Screens read it through [AppScope]
/// and call the core directly for their own data; there is no cluster
/// logic here.
class AppController extends ChangeNotifier with WidgetsBindingObserver {
  AppController({required this.core, required this.platform});

  final KvnCore core;
  final PlatformServices platform;

  BootPhase phase = BootPhase.starting;
  CoreException? bootError;
  AppInfo? info;

  /// The node's xray archives are inside the app (else downloaded).
  bool xrayBundled = false;
  ClusterState? cluster;

  /// Null until an invite was accepted.
  ProfileState? profile;

  /// The core cannot read this app's stored admin data (`storage_corrupt`
  /// from `cluster.state`): the app starts without the admin role, the
  /// screens explain, and a root recovery sets the damaged data aside.
  bool adminDataDamaged = false;

  /// The same for the client profile; a new invite replaces it.
  bool profileDamaged = false;
  VpnState vpn = const VpnState();

  /// The profile's servers with their last check and the chosen mode
  /// (`vpn.servers`); empty until loaded (or with an older core).
  ServerList servers = const ServerList();

  /// Why the system VPN stopped by itself; cleared by the next connect.
  VpnNotice? vpnNotice;

  /// The connect button starts the system VPN (Android; macOS builds with
  /// a usable packet tunnel extension); else the test proxy.
  bool get systemVpn => info?.systemVpn == true;

  /// The UI language; null: follow the system.
  final localeValue = ValueNotifier<Locale?>(null);
  Locale? get locale => localeValue.value;

  /// A kvn:// link from the system, waiting to be shown.
  String? pendingLink;

  StreamSubscription<CoreEvent>? _events;
  StreamSubscription<void>? _links;
  StreamSubscription<VpnNotice>? _notices;
  StreamSubscription<Map<String, dynamic>>? _vpnStatus;

  /// The engine runs in this app's core (Android, the test proxy), not
  /// in a platform extension (macOS): the core watches the link.
  bool _coreRunsVpn = true;
  bool _observing = false;
  bool? _foreground;

  bool get isAdmin => cluster?.initialized == true;
  bool get isClient => profile != null;

  /// The core's data directory (from the platform; for tests).
  String baseDir = '';

  /// Opens the core and loads the state. [dataDir]: see
  /// [CoreTransport.open] (integration tests).
  Future<void> start({String? dataDir}) async {
    _events ??= core.events.listen(_onEvent);
    _notices ??= platform.vpnNotices.listen((n) {
      vpnNotice = n;
      notifyListeners();
    });
    // macOS: the engine runs in the VPN extension; the platform reports
    // its state and counters.
    _vpnStatus ??= platform.vpnStatus.listen((m) {
      if (systemVpn) setVpn(VpnState.fromJson(m));
    });
    try {
      info = await platform.appInfo();
      localeValue.value = await _loadLocale();
    } catch (_) {
      // Settings are optional.
    }
    await _syncLanguage();
    try {
      final open = await core.open(dataDir: dataDir);
      xrayBundled = open['xray_bundled'] == true;
      baseDir = open['base_dir'] as String? ?? '';
      await _loadCluster();
      await _loadProfile();
      vpn = VpnState.fromJson(await core.call('vpn.state'));
      if (systemVpn) {
        // A VPN started earlier (or by the system) may be on already.
        final s = await platform.vpnState();
        if (s != null) vpn = VpnState.fromJson(decodeEnvelope(s).result);
        _coreRunsVpn = s == null;
      }
      phase = BootPhase.ready;
      bootError = null;
      await _loadServers();
    } on CoreException catch (e) {
      phase = BootPhase.failed;
      bootError = e;
    }
    notifyListeners();
    if (phase == BootPhase.ready) {
      _links ??= platform.linkAvailable.listen((_) => _takeLink());
      unawaited(_takeLink());
      if (!_observing) {
        _observing = true;
        WidgetsBinding.instance.addObserver(this);
      }
      final ls = WidgetsBinding.instance.lifecycleState;
      _setForeground(ls == null || ls == AppLifecycleState.resumed);
    }
  }

  // The core confirms the link often while the UI is visible, rarely in
  // the background (vpn.monitor); coming back checks it at once.
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    switch (state) {
      case AppLifecycleState.resumed:
        _setForeground(true);
      case AppLifecycleState.paused || AppLifecycleState.hidden || AppLifecycleState.detached:
        _setForeground(false);
      case AppLifecycleState.inactive:
        break;
    }
  }

  void _setForeground(bool fg) {
    if (phase != BootPhase.ready || !_coreRunsVpn || _foreground == fg) return;
    _foreground = fg;
    unawaited(core.call('vpn.monitor', {'foreground': fg}).then((_) {}, onError: (_) {}));
    if (fg && vpn.state == 'running') unawaited(checkLink());
  }

  /// Asks the core to confirm the link now (`vpn.check`).
  Future<void> checkLink() async {
    try {
      final r = await core.call('vpn.check');
      if (_coreRunsVpn) setVpn(VpnState.fromJson(r));
    } on CoreException {
      // An older core, or closed: the events still tell.
    }
  }

  /// Makes the server setup files available to the core (Android copies
  /// them out of the APK on first need).
  Future<void> prepareAdminAssets() => core.prepareAdminAssets();

  Future<void> reloadCluster() async {
    await _loadCluster();
    notifyListeners();
  }

  /// Damaged admin data does not stop the app (the client side, the
  /// welcome screen with recovery still work); other errors do.
  Future<void> _loadCluster() async {
    try {
      cluster = ClusterState.fromJson(await core.call('cluster.state'));
      adminDataDamaged = false;
    } on CoreException catch (e) {
      if (e.code != ErrorCode.storageCorrupt) rethrow;
      cluster = ClusterState.fromJson(const {'initialized': false});
      adminDataDamaged = true;
    }
  }

  Future<void> _loadProfile() async {
    try {
      profile = ProfileState.fromJson(await core.call('profile.state'));
      profileDamaged = false;
    } on CoreException catch (e) {
      if (e.code != ErrorCode.notEnrolled && e.code != ErrorCode.storageCorrupt) rethrow;
      profile = null;
      profileDamaged = e.code == ErrorCode.storageCorrupt;
    }
  }

  /// The servers and the mode, without checking them.
  Future<void> _loadServers() async {
    if (profile == null) return;
    try {
      servers = _withCurrent(ServerList.fromJson(await core.call('vpn.servers', {'probe': false})));
    } on CoreException {
      // Not enrolled, or an older core: the profile's names still show.
    }
  }

  /// The engine outside the app's core (the macOS extension) runs the
  /// server it reports; the app's core does not know it.
  ServerList _withCurrent(ServerList l) => _coreRunsVpn ? l : l.withCurrent(vpn.server?.id ?? '');

  /// Checks every server of the profile now (short tunnels of their own;
  /// the VPN is not touched) and returns the list.
  Future<ServerList> probeServers() async {
    servers = _withCurrent(ServerList.fromJson(await core.call('vpn.servers', {'probe': true})));
    notifyListeners();
    return servers;
  }

  /// The user's choice: '' automatic, else the server's ID. The app's core
  /// keeps it; a VPN running outside it (macOS) is told too.
  Future<void> selectServer(String id) async {
    final r = await core.call('vpn.select', {'server': id});
    servers = servers.withPinned(id);
    if (_coreRunsVpn) {
      vpn = VpnState.fromJson(r);
    } else if (systemVpn && platform is VpnServerSelector) {
      final out = await (platform as VpnServerSelector).vpnSelect(id);
      if (out != null) {
        final r = decodeEnvelope(out).result;
        if (r['state'] == 'running') setVpn(VpnState.fromJson(r));
      }
    }
    notifyListeners();
  }

  /// Asks the node for a fresh profile (status, traffic, quota).
  Future<void> refreshProfile() async {
    profile = ProfileState.fromJson(await core.call('profile.refresh'));
    notifyListeners();
  }

  void setProfile(ProfileState p) {
    profile = p;
    profileDamaged = false;
    notifyListeners();
  }

  Future<void> _takeLink() async {
    try {
      final link = await platform.takeLink();
      if (link != null && link.isNotEmpty) {
        pendingLink = link;
        notifyListeners();
      }
    } catch (_) {
      // No link support on this platform.
    }
  }

  /// The UI took [pendingLink].
  String? consumeLink() {
    final l = pendingLink;
    pendingLink = null;
    return l;
  }

  /// The last events of the core (without traffic counters), for
  /// diagnostics. The core puts no secrets into events.
  final List<CoreEvent> recentEvents = [];
  static const _maxRecent = 200;

  void _onEvent(CoreEvent e) {
    if (e.type != 'vpn.stats') {
      if (recentEvents.length == _maxRecent) recentEvents.removeAt(0);
      recentEvents.add(e);
    }
    switch (e.type) {
      case 'profile.changed':
        final st = e.data['state'];
        if (st is Map) {
          profile = ProfileState.fromJson(st.cast<String, dynamic>());
          profileDamaged = false;
          notifyListeners();
          // Servers may have come or gone.
          unawaited(_loadServers().then((_) => notifyListeners()));
        }
      case 'vpn.state':
        final state = e.data['state'] as String? ?? vpn.state;
        vpn = vpn.copyWith(
          state: state,
          lastError: e.data['message'] as String? ?? '',
          stats: state == 'starting' ? const VpnStats() : null,
          link: state == 'running' ? null : '',
          clearServer: state == 'stopped' || state == 'failed',
        );
        if (vpn.server == null) servers = servers.withCurrent('');
        notifyListeners();
      case 'vpn.server':
        final next = VpnServer.fromJson(e.data);
        final prev = vpn.server;
        // The event has no time: a change of server or reason is now.
        final same = prev != null && prev.id == next.id && prev.reason == next.reason;
        vpn = vpn.copyWith(
          server: VpnServer(
            id: next.id,
            name: next.name,
            pinned: next.pinned,
            reason: next.reason,
            fromId: next.fromId,
            fromName: next.fromName,
            since: same ? prev.since : (next.since ?? DateTime.now()),
          ),
        );
        servers = servers.withPinned(next.pinned ? next.id : '').withCurrent(next.id);
        notifyListeners();
      case 'vpn.link':
        vpn = vpn.copyWith(link: e.data['state'] as String? ?? '');
        notifyListeners();
      case 'vpn.stats':
        vpn = vpn.copyWith(stats: VpnStats.fromJson(e.data));
        notifyListeners();
    }
  }

  void setVpn(VpnState v) {
    vpn = v;
    servers = servers.withCurrent(v.server?.id ?? '');
    notifyListeners();
  }

  /// Turns the connection on: the system VPN where it exists (the
  /// platform asks for the permission), else the test proxy. Throws
  /// [CoreException] (e.g. `vpn_permission_denied`, `access_denied`).
  Future<void> connectVpn() async {
    vpnNotice = null;
    notifyListeners();
    final Map<String, dynamic> r;
    if (systemVpn) {
      r = decodeEnvelope(await platform.vpnConnect()).result;
    } else {
      r = await core.call('vpn.start', {'mode': 'proxy', 'socks_listen': proxySocks, 'http_listen': proxyHttp});
    }
    setVpn(VpnState.fromJson(r));
  }

  Future<void> disconnectVpn() async {
    final r = systemVpn ? decodeEnvelope(await platform.vpnDisconnect()).result : await core.call('vpn.stop');
    setVpn(VpnState.fromJson(r));
  }

  // Settings of the UI itself: a small JSON file in the app's private
  // directory (no secrets).
  File? get _settingsFile {
    final dir = info?.settingsDir ?? '';
    return dir.isEmpty ? null : File('$dir/ui-settings.json');
  }

  Future<Locale?> _loadLocale() async {
    final f = _settingsFile;
    if (f == null || !await f.exists()) return null;
    final j = jsonDecode(await f.readAsString());
    final code = j is Map ? j['locale'] : null;
    return code is String && code.isNotEmpty ? Locale(code) : null;
  }

  Future<void> setLocale(Locale? l) async {
    localeValue.value = l;
    notifyListeners();
    try {
      await platform.setAppLanguage(l?.languageCode ?? '');
    } catch (_) {
      // The UI's own setting still applies.
    }
    await _saveLocale(l);
  }

  Future<void> _saveLocale(Locale? l) async {
    final f = _settingsFile;
    if (f == null) return;
    await f.parent.create(recursive: true);
    await f.writeAsString(jsonEncode({'locale': l?.languageCode}));
  }

  /// The platform's texts (Android notifications) follow the app's
  /// language. Where the platform keeps the language (Android), its value
  /// wins: Android 13+ lets the user change the app's language in the
  /// system settings as well. Otherwise (never set, macOS) the app tells
  /// the platform its own setting.
  Future<void> _syncLanguage() async {
    try {
      final native = await platform.appLanguage();
      if (native == null) {
        await platform.setAppLanguage(locale?.languageCode ?? '');
        return;
      }
      final want = native.isEmpty ? null : Locale(native.split(RegExp('[-_]')).first);
      if (want?.languageCode == locale?.languageCode) return;
      localeValue.value = want;
      notifyListeners();
      await _saveLocale(want);
    } catch (_) {
      // Optional, as the settings file.
    }
  }

  // Android 13+: the system settings changed the app's language (or the
  // app did, through setAppLanguage).
  @override
  void didChangeLocales(List<Locale>? locales) => unawaited(_syncLanguage());

  @override
  void dispose() {
    if (_observing) WidgetsBinding.instance.removeObserver(this);
    _events?.cancel();
    _links?.cancel();
    _notices?.cancel();
    _vpnStatus?.cancel();
    localeValue.dispose();
    super.dispose();
  }
}

/// Gives the widget tree the [AppController].
class AppScope extends InheritedNotifier<AppController> {
  const AppScope({super.key, required AppController controller, required super.child}) : super(notifier: controller);

  static AppController of(BuildContext context) => context.dependOnInheritedWidgetOfExactType<AppScope>()!.notifier!;

  /// Without listening (for callbacks).
  static AppController read(BuildContext context) =>
      (context.getElementForInheritedWidgetOfExactType<AppScope>()!.widget as AppScope).notifier!;
}
