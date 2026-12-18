import 'package:material_ui/material_ui.dart';

import '../state/app_controller.dart';
import 'accept_invite.dart';
import 'admin_common.dart';
import 'admin_join.dart';
import 'admin_pair.dart';
import 'clients.dart';
import 'common.dart';
import 'connection.dart';
import 'networks.dart';
import 'servers.dart';
import 'settings.dart';
import 'welcome.dart';

final rootNavigatorKey = GlobalKey<NavigatorState>();

/// Chooses the top screen from what this app is: nothing yet (welcome),
/// a client (connection screen only), an admin (clients, servers) or
/// both. A family member with an invite never sees admin screens; nor does
/// an unfinished "set up my own server" (no server yet, issue #16): the
/// start choice stays until a server exists. With several managed
/// networks (issue #17) the admin tabs are there while any of them is
/// ready; they show the active one.
class Root extends StatefulWidget {
  const Root({super.key});

  @override
  State<Root> createState() => _RootState();
}

class _RootState extends State<Root> {
  bool _joinShown = false;

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    if (app.pendingLink != null && app.phase == BootPhase.ready) {
      WidgetsBinding.instance.addPostFrameCallback((_) => _openLink(app));
    }
    // A join that waited when the app closed: its screen once at start.
    if (app.phase == BootPhase.ready && app.joinPending && !_joinShown) {
      _joinShown = true;
      WidgetsBinding.instance.addPostFrameCallback(
        (_) => rootNavigatorKey.currentState?.push(MaterialPageRoute<void>(builder: (_) => const AdminJoinScreen())),
      );
    }
    return switch (app.phase) {
      BootPhase.starting => const _Splash(),
      BootPhase.failed => _BootError(app: app),
      BootPhase.ready when !app.managesAny && !app.isClient => const WelcomeScreen(),
      BootPhase.ready when !app.managesAny => const ConnectionScreen(standalone: true),
      BootPhase.ready => const HomeShell(),
    };
  }

  void _openLink(AppController app) {
    final link = app.consumeLink();
    if (link == null) return;
    rootNavigatorKey.currentState?.push(MaterialPageRoute<void>(builder: (_) => screenForLink(app, link)));
  }
}

/// The screen for a kvn:// link from the system, a QR or a paste: an
/// invite of a device (`kvn://i/`), an admin invitation (`kvn://a/`, the
/// joining of this device) or a new admin device's answer (`kvn://r/`, for
/// the main device).
Widget screenForLink(AppController app, String link) {
  if (isAdminInvite(link)) return AdminJoinScreen(initialLink: link);
  if (isAdminRequest(link) && app.cluster?.root == true) return AdminGrantScreen(request: link);
  return AcceptInviteScreen(initialLink: link);
}

class _Splash extends StatelessWidget {
  const _Splash();

  @override
  Widget build(BuildContext context) => const Scaffold(
    body: SafeArea(child: Center(child: CircularProgressIndicator())),
  );
}

class _BootError extends StatelessWidget {
  const _BootError({required this.app});

  final AppController app;

  @override
  Widget build(BuildContext context) => Scaffold(
    body: SafeArea(
      child: Center(
        child: ErrorPanel(title: context.l.bootFailedTitle, error: app.bootError!, onRetry: app.start),
      ),
    ),
  );
}

/// Admin (and possibly client) navigation: a bar on narrow windows, a
/// rail on wide ones.
class HomeShell extends StatefulWidget {
  const HomeShell({super.key});

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> {
  int _index = 0;
  bool? _wasClient;
  bool? _wasReady;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    // Just accepted an invite: show the connection.
    final app = AppScope.of(context);
    final isClient = app.isClient;
    if (_wasClient == false && isClient) _index = 0;
    _wasClient = isClient;
    // Another managed network with other admin tabs (ready or not): show
    // its first admin tab.
    final ready = app.adminReady;
    if (_wasReady != null && _wasReady != ready) _index = isClient ? 1 : 0;
    _wasReady = ready;
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final app = AppScope.of(context);
    // The admin tabs of the active network, made anew when it changes (they
    // load their own data); a network not ready yet (unfinished setup, a
    // join waiting, ...) gets one page saying what is left there.
    final net = app.activeNetwork;
    final admin = <(Widget, NavigationDestination)>[
      if (app.adminReady) ...[
        (
          ClientsScreen(key: ValueKey('clients.$net')),
          NavigationDestination(
            icon: const Icon(Icons.people_outline),
            selectedIcon: const Icon(Icons.people),
            label: l.navClients,
          ),
        ),
        (
          ServersScreen(key: ValueKey('servers.$net')),
          NavigationDestination(
            icon: const Icon(Icons.dns_outlined),
            selectedIcon: const Icon(Icons.dns),
            label: l.navServers,
          ),
        ),
      ] else
        (
          NetworkPendingScreen(key: ValueKey('pending.$net')),
          NavigationDestination(
            icon: const Icon(Icons.construction_outlined),
            selectedIcon: const Icon(Icons.construction),
            label: l.navNetwork,
          ),
        ),
    ];
    final pages = <(Widget, NavigationDestination)>[
      if (app.isClient)
        (
          const ConnectionScreen(),
          NavigationDestination(
            icon: const Icon(Icons.shield_outlined),
            selectedIcon: const Icon(Icons.shield),
            label: l.navConnection,
          ),
        ),
      ...admin,
      (
        const SettingsScreen(),
        NavigationDestination(
          icon: const Icon(Icons.settings_outlined),
          selectedIcon: const Icon(Icons.settings),
          label: l.navSettings,
        ),
      ),
    ];
    final index = _index.clamp(0, pages.length - 1);
    final body = IndexedStack(index: index, children: [for (final p in pages) p.$1]);
    final wide = MediaQuery.sizeOf(context).width >= 720;
    if (wide) {
      return Scaffold(
        body: Row(
          children: [
            NavigationRail(
              selectedIndex: index,
              labelType: NavigationRailLabelType.all,
              onDestinationSelected: (i) => setState(() => _index = i),
              destinations: [
                for (final p in pages)
                  NavigationRailDestination(icon: p.$2.icon, selectedIcon: p.$2.selectedIcon, label: Text(p.$2.label)),
              ],
            ),
            const VerticalDivider(width: 1),
            // The rail keeps the display cutout on its side; the page
            // next to it must not inset itself again.
            Expanded(
              child: MediaQuery.removePadding(
                context: context,
                removeLeft: Directionality.of(context) == TextDirection.ltr,
                removeRight: Directionality.of(context) == TextDirection.rtl,
                child: body,
              ),
            ),
          ],
        ),
      );
    }
    return Scaffold(
      body: body,
      bottomNavigationBar: NavigationBar(
        selectedIndex: index,
        onDestinationSelected: (i) => setState(() => _index = i),
        destinations: [for (final p in pages) p.$2],
      ),
    );
  }
}
