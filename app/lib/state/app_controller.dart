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

  /// The active managed network's state (`cluster.state`): every admin
  /// screen shows it.
  ClusterState? cluster;

  /// Every network this device manages (`cluster.list`, issue #17), the
  /// active one marked; empty with an older core.
  List<ManagedNetwork> networks = const [];

  /// The active managed network's ID in [networks] ('' when the device
  /// manages none, or with an older core).
  String activeNetwork = '';

  /// The core lists managed networks (`cluster.list`).
  bool networksSupported = false;

  /// The active connection's state; null when there is none (no invite
  /// accepted, the last connection removed).
  ProfileState? profile;

  /// Every connection of this device (`profile.list`), the active one
  /// marked; empty with an older core.
  List<AccessEntry> accesses = const [];

  /// The core cannot read this app's stored admin data (`storage_corrupt`
  /// from `cluster.state`): the app starts without the admin role, the
  /// screens explain, and a root recovery sets the damaged data aside.
  bool adminDataDamaged = false;

  /// The same for the active connection; a new invite adds a working one
  /// (the damaged one can be removed under Connections).
  bool profileDamaged = false;
  VpnState vpn = const VpnState();

  /// The profile's servers with their last check and the chosen mode
  /// (`vpn.servers`); empty until loaded (or with an older core).
  ServerList servers = const ServerList();

  /// Why the system VPN stopped by itself; cleared by the next connect.
  VpnNotice? vpnNotice;

  /// Split tunnelling of the connection in use (`routing.get`); null
  /// before it is loaded, without a connection, with an older core, or
  /// where the app does not offer it ([routingOffered]).
  RoutingInfo? routing;

  /// The connection's split tunnelling settings cannot be read
  /// (`storage_corrupt`): the VPN runs with everything through it, and the
  /// screen offers to start over.
  bool routingDamaged = false;

  /// The app offers split tunnelling by address: on every platform. On
  /// macOS the engine runs in the packet tunnel extension, which gets the
  /// rules with the profile file and the local network's resolvers itself
  /// (docs/M5.md, 17.9); per app it is Android only ([appsOffered]).
  bool get routingOffered => info != null;

  /// The "What goes through the VPN" row and screen are there for the
  /// connection in use.
  bool get routingAvailable => routingOffered && (routing != null || routingDamaged);

  /// Some traffic besides the local network goes direct.
  bool get splitRouting => routingAvailable && routing?.direct == true;

  /// Per-app split tunnelling of this device (`routing.apps_get`); null
  /// before it is loaded, with an older core, or where the app does not
  /// offer it ([appsOffered]).
  AppsInfo? apps;

  /// The per-app setting cannot be read (`storage_corrupt`): every app
  /// goes through the VPN, and the screen offers to start over.
  bool appsDamaged = false;

  /// The app offers the choice of apps: Android only (on macOS per-app VPN
  /// needs device management, docs/M5.md 10.2).
  bool get appsOffered => info?.platform == 'android' && platform is AppSelector;

  /// Some apps go around the VPN: the status says "some traffic direct"
  /// (the direct counter does not see them: they never reach the engine).
  bool get appsBypass => appsOffered && apps?.bypass == true;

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

  /// The active managed network's entry of [networks].
  ManagedNetwork? get activeManaged => networks.where((n) => n.active).firstOrNull;

  /// Some network this device manages is ready for admin work (the active
  /// one or another): the admin tabs are there, with a way to switch.
  bool get managesAny => adminReady || networks.any((n) => n.usable);

  /// The managed network with cluster ID [clusterId], if this device
  /// manages it.
  ManagedNetwork? managedFor(String clusterId) =>
      clusterId.isEmpty ? null : networks.where((n) => n.clusterId == clusterId).firstOrNull;

  /// "Set up my own server" was started but no server exists yet: a
  /// network of this app's own with nothing in it. The app does not show
  /// the admin role for it (issue #16): the start choice stays, and
  /// setting up continues with the server.
  bool get setupUnfinished {
    final c = cluster;
    return c != null &&
        c.initialized &&
        c.root &&
        c.servers == 0 &&
        c.clients == 0 &&
        c.devices == 0 &&
        c.recovery == null;
  }

  /// The app manages a network (with at least a server or a person).
  bool get adminReady => isAdmin && !setupUnfinished;

  /// This app waits to become a second admin device (admin.join).
  bool get joinPending => !isAdmin && cluster?.join != null;

  /// The device's own connection: one through the network this app
  /// manages that has not ended (active or not) — by the network's ID, or
  /// by the device this app is known as in it ([selfDevice]; the network
  /// may have a new ID after "Become the main device").
  AccessEntry? get ownAccess {
    final c = cluster;
    if (!isAdmin || c == null) return null;
    final own = liveAccessFor(c.id, _selfKey);
    if (own != null) return own;
    // An older core without the list: the active connection.
    final p = profile;
    if (accesses.isEmpty && p != null && p.clusterId == c.id && p.state != 'revoked') {
      return AccessEntry(id: '', active: true, state: p);
    }
    return null;
  }

  /// A connection that has not ended through the managed network with
  /// cluster ID [clusterId] and list ID [networkId]: its cluster ID is
  /// that one, or its device is the one this app is known as there.
  AccessEntry? liveAccessFor(String clusterId, String networkId) {
    final self = _selfDevices[networkId]?.device ?? '';
    for (final a in accesses) {
      final s = a.state;
      if (s == null || s.state == 'revoked') continue;
      if (s.clusterId == clusterId || (self.isNotEmpty && s.deviceId == self)) return a;
    }
    return null;
  }

  /// The active connection goes through the network this app manages.
  bool get hasOwnAccess {
    final p = profile;
    return isAdmin && p != null && p.clusterId == cluster!.id && p.state != 'revoked';
  }

  /// Offer "Connect this device": a network with a server, and this
  /// device has no connection through it yet (one through another network
  /// stays: the own one is added next to it).
  bool get canConnectSelf => adminReady && (cluster?.servers ?? 0) > 0 && ownAccess == null;

  /// The person and device "Connect this device" made for this app in the
  /// active managed network (or found as this app's), kept per network in
  /// the UI settings: a later try reuses them instead of adding another
  /// person (an invite that was not accepted, a removed connection).
  SelfDevice? get selfDevice => _selfDevices[_selfKey];
  final Map<String, SelfDevice> _selfDevices = {};

  /// The key of the active managed network: its list ID, which stays
  /// after "Become the main device" (with an older core, the cluster ID).
  String get _selfKey => activeNetwork.isNotEmpty ? activeNetwork : (cluster?.id ?? '');

  Future<void> rememberSelfDevice(SelfDevice d) async {
    final key = _selfKey;
    if (key.isEmpty) return;
    _selfDevices[key] = d;
    notifyListeners();
    try {
      await _saveSettings();
    } catch (_) {
      // Kept for this run.
    }
  }

  /// What "Connect this device" has to do in the active managed network
  /// (device.list): nothing if a connection of this app holds one of its
  /// devices; a new invite for this app's device that has not connected
  /// (or whose connection was removed here); a new device for this app's
  /// person; or a new person (null [SelfPlan.clientId]).
  Future<SelfPlan> planConnectSelf() async {
    final devices = DeviceInfo.listFrom(await core.call('device.list'));
    final live = {
      for (final a in accesses)
        if (a.state != null && a.state!.state != 'revoked' && a.state!.deviceId.isNotEmpty) a.state!.deviceId,
    };
    final mine = devices.where((d) => live.contains(d.id)).firstOrNull;
    if (mine != null) {
      await rememberSelfDevice(SelfDevice(client: mine.clientId, device: mine.id));
      return const SelfPlan(connected: true);
    }
    final self = selfDevice;
    if (self == null) return const SelfPlan();
    final clients = ClientInfo.listFrom(await core.call('client.list'));
    final client = clients.where((c) => c.id == self.client && c.status != 'revoked').firstOrNull;
    if (client == null) return const SelfPlan();
    // The device moved to another installation (an invite with reset):
    // not this app's any more.
    final taken = accesses.any((a) => a.state?.deviceId == self.device && a.state?.reason == 'device_reset');
    final device = devices.where((d) => d.id == self.device && d.clientId == client.id).firstOrNull;
    if (device == null || taken) return SelfPlan(clientId: client.id, clientName: client.name);
    return SelfPlan(
      clientId: client.id,
      clientName: client.name,
      deviceId: device.id,
      deviceName: device.name,
      reset: device.enrolledAt != null,
    );
  }

  bool get _vpnOn => vpn.state == 'running' || vpn.state == 'starting';

  /// Accepts an invitation (profile.accept): its connection is added next
  /// to the others (or renews the one of the same network) and becomes
  /// the one in use. The core refuses that while its VPN runs, so a VPN
  /// that is on is stopped first and started again afterwards — through
  /// the new connection, or through the previous one if the accept failed
  /// (the core then keeps everything as it was).
  Future<ProfileState> acceptInvite(String link) async {
    final wasOn = _vpnOn;
    if (wasOn) await disconnectVpn();
    try {
      final p = ProfileState.fromJson(await core.call('profile.accept', {'link': link}));
      setProfile(p);
      await _loadAccesses();
      await _loadServers();
      await _loadRouting();
      notifyListeners();
      return p;
    } finally {
      if (wasOn) await _reconnect();
    }
  }

  /// Makes connection [id] the one in use (profile.use). A VPN that is on
  /// is stopped first and connects again through the chosen one (the same
  /// on every platform; the core refuses a switch under its running VPN).
  Future<void> useAccess(String id) async {
    final wasOn = _vpnOn;
    if (wasOn) await disconnectVpn();
    try {
      _setAccesses(AccessEntry.listFrom(await core.call('profile.use', {'id': id})));
      servers = const ServerList();
      await _loadProfile();
      await _loadServers();
      await _loadRouting();
      notifyListeners();
    } finally {
      if (wasOn) await _reconnect();
    }
  }

  /// Forgets connection [id] on this device (profile.remove). Removing the
  /// one in use while the VPN is on turns the VPN off; it stays off.
  Future<void> removeAccess(String id) async {
    final active = accesses.where((a) => a.active).firstOrNull?.id;
    if (id == active && _vpnOn) await disconnectVpn();
    _setAccesses(AccessEntry.listFrom(await core.call('profile.remove', {'id': id})));
    if (id == active) {
      servers = const ServerList();
      await _loadProfile();
      await _loadServers();
      await _loadRouting();
    }
    notifyListeners();
  }

  /// Asks the node for connection [id]'s state now (an inactive one goes
  /// through short tunnels of its own; the VPN is not touched).
  Future<void> refreshAccess(String id) async {
    final st = ProfileState.fromJson(await core.call('profile.refresh', {'id': id}));
    _setAccesses([for (final a in accesses) a.id == id ? a.copyWith(state: st) : a]);
    if (accesses.any((a) => a.id == id && a.active)) profile = st;
    notifyListeners();
  }

  /// Refreshes the connections not in use (when the list is opened):
  /// each in turn; one that does not answer keeps its last state.
  Future<void> refreshInactive() async {
    await Future.wait([
      for (final a in accesses)
        if (!a.active && a.state != null) refreshAccess(a.id).then((_) {}, onError: (Object _) {}),
    ]);
  }

  void _setAccesses(List<AccessEntry> l) {
    accesses = l;
  }

  Future<void> reloadAccesses() async {
    await _loadAccesses();
    notifyListeners();
  }

  Future<void> _loadAccesses() async {
    try {
      _setAccesses(AccessEntry.listFrom(await core.call('profile.list')));
    } on CoreException {
      // An older core, or a damaged list: the active connection still
      // shows through profile.state.
      _setAccesses(const []);
    }
  }

  /// Turns the VPN on again after [acceptInvite]; a failure leaves it off
  /// (the connect button is there), the accept's own result stands.
  Future<void> _reconnect() async {
    try {
      await connectVpn();
    } catch (_) {
      notifyListeners();
    }
  }

  /// Every server refused this app's admin key (`admin_key_refused`) in
  /// the active network: revoked, the network moved to another key, or the
  /// clock is off. The admin screens offer to forget the role
  /// (admin.leave). Kept per network: a refusal in one network is never
  /// shown on another's screens.
  bool get adminAccessLost => _lostNetworks.contains(activeNetwork);
  final Set<String> _lostNetworks = {};

  /// Notes of `record.overwritten` (another admin replaced a recent
  /// change of this app), newest last.
  final List<OverwriteNote> overwrites = [];
  static const _maxOverwrites = 20;

  /// The notes of the active network matching [test], newest first.
  List<OverwriteNote> overwritesWhere(bool Function(OverwriteNote n) test) =>
      overwrites.reversed.where((n) => (n.network.isEmpty || n.network == activeNetwork) && test(n)).toList();

  /// The waits of pending joins (admin.join_wait), one per network that
  /// is joining, kept here so that the screen may close and open again;
  /// each waits in the background for its own network.
  final Map<String, _JoinWait> _joins = {};

  /// The wait of the active network's join.
  Operation? get joinOp => _joins[activeNetwork]?.op;

  /// The last `join` progress of the active network's wait: `waiting`,
  /// `unreachable`, `granted`, `syncing`; empty before the first.
  String get joinState => _joins[activeNetwork]?.state ?? '';

  /// Why the active network's wait ended without the role (not
  /// `cancelled`).
  CoreException? get joinError => _joins[activeNetwork]?.error;

  /// The network this app joined (set when the active network's wait
  /// succeeds; the screen clears it).
  ClusterState? get joined => _joins[activeNetwork]?.joined;
  set joined(ClusterState? v) => _joins[activeNetwork]?.joined = v;

  StreamSubscription<CoreException>? _failureSub;

  /// The core's data directory (from the platform; for tests).
  String baseDir = '';

  /// Opens the core and loads the state. [dataDir]: see
  /// [CoreTransport.open] (integration tests).
  Future<void> start({String? dataDir}) async {
    _events ??= core.events.listen(_onEvent);
    _failureSub ??= core.failures.listen(_onFailure);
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
      await _loadAccesses();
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
      await _loadRouting();
      await _loadApps();
      // Pending joins wait in the background, each for its own network.
      if (networksSupported) {
        for (final n in networks) {
          if (n.state == 'joining') startJoinWait(n.id);
        }
      } else if (joinPending) {
        startJoinWait();
      }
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
    if (phase != BootPhase.ready || _foreground == fg) return;
    _foreground = fg;
    // Also where the engine runs outside the core (macOS): the core
    // updates the lists by URL and the presets while the UI is visible.
    unawaited(core.call('vpn.monitor', {'foreground': fg}).then((_) {}, onError: (_) {}));
    if (_coreRunsVpn && fg && vpn.state == 'running') unawaited(checkLink());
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

  void _onFailure(CoreException e) {
    if (e.code != ErrorCode.adminKeyRefused) return;
    // The network of the failed call (an older core does not say: then
    // the active one).
    final net = e.network.isNotEmpty ? e.network : activeNetwork;
    if (net == activeNetwork && !isAdmin) return;
    if (_lostNetworks.add(net)) notifyListeners();
  }

  /// Makes managed network [id] the active one (cluster.use): the admin
  /// screens show it from now on. The core answers `busy` while a server
  /// is set up or upgraded, or a recovery or takeover runs.
  Future<void> useNetwork(String id) async {
    if (id == activeNetwork) return;
    _setNetworks(await core.call('cluster.use', {'id': id}));
    await _loadCluster();
    notifyListeners();
  }

  /// Forgets the admin role of this device in the active network
  /// (admin.leave: the core sets its data aside, nothing is deleted; the
  /// network leaves the list, another one becomes active). [force]: also
  /// for the main device (an unfinished setup) and an unfinished recovery.
  Future<void> forgetAdminRole({bool force = false}) async {
    final net = activeNetwork;
    await core.call('admin.leave', {if (force) 'force': true});
    _lostNetworks.remove(net);
    overwrites.removeWhere((n) => n.network == net || n.network.isEmpty);
    _joins.remove(net);
    await reloadCluster();
  }

  /// Starts (or restarts after a failure) the wait of the pending join of
  /// network [id] (default: the active one); nothing if it runs.
  void startJoinWait([String? id]) {
    final net = id ?? activeNetwork;
    final prev = _joins[net];
    if (prev != null && !prev.op.isFinished) return;
    final op = core.start('admin.join_wait', {if (networksSupported && net.isNotEmpty) 'id': net});
    final w = _JoinWait(op);
    _joins[net] = w;
    op.progress.listen((p) {
      if (p is JoinProgress && p.state != w.state) {
        w.state = p.state;
        notifyListeners();
      }
    });
    op.result.then(
      (r) async {
        if (_joins[net] != w) return;
        await _loadCluster();
        w.joined = ClusterState.fromJson(r);
        w.state = 'done';
        notifyListeners();
      },
      onError: (Object e) async {
        if (_joins[net] != w) return;
        final err = e is CoreException ? e : CoreException('failed', '$e');
        // `busy`: a wait started earlier still runs in the core (the app
        // restarted its UI); its end comes as the cluster changes.
        if (err.code != ErrorCode.cancelled) w.error = err;
        await _loadCluster();
        notifyListeners();
      },
    );
    notifyListeners();
  }

  /// Cancels the pending join of network [id] (default: the active one):
  /// its keys and state are deleted, the network leaves the list.
  Future<void> cancelJoin([String? id]) async {
    final net = id ?? activeNetwork;
    final op = _joins.remove(net)?.op;
    try {
      await core.call('admin.join_cancel', {if (networksSupported && net.isNotEmpty) 'id': net});
    } on CoreException catch (e) {
      if (e.code != ErrorCode.notFound) rethrow;
    }
    // admin.join_cancel ends the wait too; this only hurries it.
    if (op != null && !op.isFinished) {
      try {
        await op.cancel();
      } on CoreException {
        // Ended meanwhile.
      }
    }
    await reloadCluster();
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
    await _loadNetworks();
  }

  Future<void> _loadNetworks() async {
    try {
      _setNetworks(await core.call('cluster.list'));
      networksSupported = true;
    } on CoreException {
      // An older core: one network, the one cluster.state shows.
      networks = const [];
      activeNetwork = '';
      networksSupported = false;
    }
  }

  void _setNetworks(Map<String, dynamic> r) {
    networks = ManagedNetwork.listFrom(r);
    activeNetwork = r['active'] as String? ?? '';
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

  /// The connection in use (`profile.list`); '' with an older core.
  String get activeAccess => accesses.where((a) => a.active).firstOrNull?.id ?? '';

  /// Split tunnelling of the connection in use, without the network.
  Future<void> _loadRouting() async {
    if (profile == null || !routingOffered) {
      routing = null;
      routingDamaged = false;
      return;
    }
    try {
      routing = RoutingInfo.fromJson(await core.call('routing.get'));
      routingDamaged = false;
    } on CoreException catch (e) {
      // An older core, or no connection: no row. A damaged settings file:
      // the row stays, the screen offers to start over.
      routing = null;
      routingDamaged = e.code == ErrorCode.storageCorrupt;
    }
  }

  Future<void> reloadRouting() async {
    await _loadRouting();
    notifyListeners();
  }

  /// Split tunnelling of connection [id] ('': the one in use).
  Future<RoutingInfo> loadRouting(String id) async =>
      RoutingInfo.fromJson(await core.call('routing.get', {if (id.isNotEmpty) 'id': id}));

  /// Changes split tunnelling of connection [id] ('': the one in use):
  /// only the fields given (the lists all at once). The core checks the
  /// entries and limits (`bad_request`, `limit_exceeded`, `list_invalid`;
  /// nothing is saved then), saves, and restarts its running engine in
  /// the same TUN if the VPN runs this connection.
  Future<RoutingInfo> setRouting(
    String id, {
    String? mode,
    List<RoutingRule>? rules,
    List<Map<String, Object?>>? lists,
  }) async {
    final r = RoutingInfo.fromJson(
      await core.call('routing.set', {
        if (id.isNotEmpty) 'id': id,
        'mode': ?mode,
        if (rules != null) 'rules': [for (final x in rules) x.toJson()],
        'lists': ?lists,
      }),
    );
    if (id.isEmpty || id == activeAccess || id == routing?.id) {
      routing = r;
      routingDamaged = false;
      notifyListeners();
    }
    return r;
  }

  /// Downloads every enabled preset and list by URL of connection [id]
  /// ('': the one in use) now, through the tunnel (`routing.update` with
  /// `force`); the result says how each went. The core's events
  /// (`routing.updated`) refresh the settings.
  Future<List<ListUpdate>> updateLists(String id) async {
    final op = core.start('routing.update', {if (id.isNotEmpty) 'id': id, 'force': true});
    final r = await op.result;
    return ListUpdate.listFrom(r['lists']);
  }

  /// The network's rules for all its devices (admin of the active
  /// network, `cluster.routing_get`; syncs with the servers).
  Future<NetworkRules> loadNetworkRules() async => NetworkRules.fromJson(await core.call('cluster.routing_get'));

  /// Changes the network's rules (`cluster.routing_set`): absent fields
  /// keep their value; [lists] replaces all the lists; [clear] removes the
  /// rules. The answer says on how many servers the change landed.
  Future<NetworkRules> setNetworkRules({String? mode, List<Map<String, Object?>>? lists, bool clear = false}) async =>
      NetworkRules.fromJson(
        await core.call('cluster.routing_set', {'mode': ?mode, 'lists': ?lists, if (clear) 'clear': true}),
      );

  /// The sources of the presets and their licences (`routing.presets`).
  Future<String> presetsNotice() async => (await core.call('routing.presets'))['notice'] as String? ?? '';

  /// The device's per-app setting.
  Future<void> _loadApps() async {
    if (!appsOffered) {
      apps = null;
      appsDamaged = false;
      return;
    }
    try {
      apps = AppsInfo.fromJson(await core.call('routing.apps_get'));
      appsDamaged = false;
    } on CoreException catch (e) {
      apps = null;
      appsDamaged = e.code == ErrorCode.storageCorrupt;
    }
  }

  Future<void> reloadApps() async {
    await _loadApps();
    notifyListeners();
  }

  /// Changes which apps go through the VPN (only the fields given). The
  /// core checks the packages, the limit and that "only" has an app
  /// (`bad_request`, `limit_exceeded`, `apps_empty`; nothing is saved
  /// then); with the VPN on, the VPN service builds a new TUN with the new
  /// lists (open connections break).
  Future<AppsInfo> setApps({String? mode, List<String>? packages}) async {
    final r = AppsInfo.fromJson(await core.call('routing.apps_set', {'mode': ?mode, 'packages': ?packages}));
    apps = r;
    appsDamaged = false;
    notifyListeners();
    return r;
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
      case 'record.overwritten':
        if (overwrites.length == _maxOverwrites) overwrites.removeAt(0);
        overwrites.add(OverwriteNote.fromJson(e.data, e.time?.toLocal() ?? DateTime.now()));
        notifyListeners();
      case 'profile.changed':
        final st = e.data['state'];
        if (st is Map) {
          final p = ProfileState.fromJson(st.cast<String, dynamic>());
          profile = p;
          profileDamaged = false;
          final id = e.data['id'];
          if (id is String && id.isNotEmpty) {
            _setAccesses([for (final a in accesses) a.id == id ? a.copyWith(state: p) : a]);
          }
          notifyListeners();
          // Servers may have come or gone.
          unawaited(_loadServers().then((_) => notifyListeners()));
          // Another connection in use: its own split tunnelling.
          if (id is String && id.isNotEmpty && id != routing?.id) unawaited(reloadRouting());
        } else {
          // No connection in use any more, or it cannot be read.
          unawaited(_loadProfile().then((_) => reloadRouting()));
        }
      case 'profile.list_changed':
        unawaited(reloadAccesses());
      case 'routing.changed' || 'routing.updating' || 'routing.updated':
        // Settings changed, or downloaded lists start or finished
        // downloading (their state and, maybe, the rules in force).
        final id = e.data['id'];
        if (id is! String || id.isEmpty || id == routing?.id || id == activeAccess) unawaited(reloadRouting());
      case 'routing.apps_changed':
        unawaited(reloadApps());
      case 'cluster.list_changed':
        unawaited(reloadCluster().catchError((Object _) {}));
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

  /// The settings file as read at start; written back whole.
  Map<String, dynamic> _settings = {};

  Future<Locale?> _loadLocale() async {
    final f = _settingsFile;
    if (f == null || !await f.exists()) return null;
    final j = jsonDecode(await f.readAsString());
    if (j is! Map) return null;
    _settings = j.cast<String, dynamic>();
    final self = _settings['self_devices'];
    if (self is Map) {
      for (final e in self.entries) {
        final v = e.value;
        if (e.key is String && v is Map && v['device'] is String && v['client'] is String) {
          _selfDevices[e.key as String] = SelfDevice(client: v['client'] as String, device: v['device'] as String);
        }
      }
    }
    final code = _settings['locale'];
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
    await _saveSettings();
  }

  Future<void> _saveSettings() async {
    final f = _settingsFile;
    if (f == null) return;
    await f.parent.create(recursive: true);
    await f.writeAsString(
      jsonEncode({
        ..._settings,
        'locale': locale?.languageCode,
        'self_devices': {
          for (final e in _selfDevices.entries) e.key: {'client': e.value.client, 'device': e.value.device},
        },
      }),
    );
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
      await _saveSettings();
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
    _failureSub?.cancel();
    _links?.cancel();
    _notices?.cancel();
    _vpnStatus?.cancel();
    localeValue.dispose();
    super.dispose();
  }
}

/// The wait of one network's pending join.
class _JoinWait {
  _JoinWait(this.op);

  final Operation op;
  String state = '';
  CoreException? error;
  ClusterState? joined;
}

/// Gives the widget tree the [AppController].
class AppScope extends InheritedNotifier<AppController> {
  const AppScope({super.key, required AppController controller, required super.child}) : super(notifier: controller);

  static AppController of(BuildContext context) => context.dependOnInheritedWidgetOfExactType<AppScope>()!.notifier!;

  /// Without listening (for callbacks).
  static AppController read(BuildContext context) =>
      (context.getElementForInheritedWidgetOfExactType<AppScope>()!.widget as AppScope).notifier!;
}

/// The person and device "Connect this device" made for this app in a
/// managed network ([AppController.selfDevice]).
class SelfDevice {
  const SelfDevice({required this.client, required this.device});

  final String client;
  final String device;
}

/// What "Connect this device" does ([AppController.planConnectSelf]).
class SelfPlan {
  const SelfPlan({
    this.connected = false,
    this.clientId,
    this.clientName = '',
    this.deviceId,
    this.deviceName = '',
    this.reset = false,
  });

  /// A connection of this app holds a device of the network already.
  final bool connected;

  /// This app's person in the network; null: a new one is added.
  final String? clientId;
  final String clientName;

  /// This app's device that gets a new invite; null: a new one is added.
  final String? deviceId;
  final String deviceName;

  /// The device had connected (its connection was removed here): the new
  /// invite replaces its credentials (device.invite with reset).
  final bool reset;
}
