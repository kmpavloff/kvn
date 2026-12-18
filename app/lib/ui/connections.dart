import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../l10n/app_localizations.dart';
import '../state/app_controller.dart';
import 'accept_invite.dart';
import 'admin_join.dart';
import 'common.dart';
import 'create_cluster.dart';
import 'format.dart';
import 'networks.dart';
import 'recover.dart';
import 'routing.dart';
import 'theme.dart';

/// The network name of a connection (or a word for a damaged one).
String accessName(AppLocalizations l, AccessEntry a) {
  final s = a.state;
  if (s == null) return l.connectionsDamagedName;
  return s.clusterName.isNotEmpty ? s.clusterName : s.clusterId;
}

/// A short status of a connection for lists: works, paused, no access.
(String, Tone) accessStatus(AppLocalizations l, ProfileState s) => switch (s.state) {
  'active' => (l.connectionsStateOk, Tone.good),
  'paused' || 'over_quota' => (l.connectionsStatePaused, Tone.warn),
  _ => (l.connectionsStateOff, Tone.bad),
};

/// Switches to connection [a], asking first only while the VPN is on (it
/// reconnects through the chosen network). Errors become a message.
Future<void> switchToAccess(BuildContext context, AccessEntry a) async {
  final app = AppScope.read(context);
  final l = context.l;
  if (a.active) return;
  final name = accessName(l, a);
  if (app.vpn.state == 'running' || app.vpn.state == 'starting') {
    final ok = await confirm(
      context,
      title: l.connectionsSwitchTitle(name),
      text: l.connectionsSwitchText(name),
      action: l.connectionsSwitchAction,
    );
    if (!ok || !context.mounted) return;
  }
  final done = await runBusy(context, () async {
    await app.useAccess(a.id);
    return true;
  });
  if (done == true && context.mounted) showMessage(context, l.connectionsSwitched(name));
}

/// One row of the networks list: a network of this device with its
/// role(s) in it: a connection through it ([access]), the admin role
/// ([managed]), or both (linked by cluster ID).
class _NetworkRow {
  _NetworkRow({this.access, this.managed});

  AccessEntry? access;
  ManagedNetwork? managed;
}

/// Every network of this device in one list (issue #17): the ones it
/// connects through ([AccessEntry], `profile.list`) and the ones it
/// manages ([ManagedNetwork], `cluster.list`), one row per network with
/// its roles (a connection, and/or main device, co-owner, helper). The
/// connection in use and the managed network shown in the admin tabs
/// are marked. Tap: connect through it (a question only while the VPN is
/// on), or manage it if there is no connection; the menu: connect through
/// it, manage it, connect this device, continue an unfinished setup or
/// join, check now, remove the connection, stop managing; at the bottom:
/// add by invitation, create a network, join one as an administrator,
/// restore control of one. The connections not in use are checked when
/// the screen opens.
class ConnectionsScreen extends StatefulWidget {
  const ConnectionsScreen({super.key});

  @override
  State<ConnectionsScreen> createState() => _ConnectionsScreenState();
}

class _ConnectionsScreenState extends State<ConnectionsScreen> {
  bool _checking = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _checkOthers());
  }

  Future<void> _checkOthers() async {
    final app = AppScope.read(context);
    setState(() => _checking = true);
    await app.reloadAccesses();
    await app.refreshInactive();
    if (mounted) setState(() => _checking = false);
  }

  Future<void> _check(AccessEntry a) async {
    final app = AppScope.read(context);
    await runBusy(context, () => app.refreshAccess(a.id));
  }

  Future<void> _remove(AccessEntry a) async {
    final app = AppScope.read(context);
    final l = context.l;
    final name = accessName(l, a);
    final vpnOn = a.active && (app.vpn.state == 'running' || app.vpn.state == 'starting');
    final ok = await confirm(
      context,
      title: l.connectionsRemoveTitle(name),
      text: vpnOn ? '${l.connectionsRemoveText(name)}\n\n${l.connectionsRemoveVpn}' : l.connectionsRemoveText(name),
      action: l.connectionsRemoveAction,
      destructive: true,
    );
    if (!ok || !mounted) return;
    final done = await runBusy(context, () async {
      await app.removeAccess(a.id);
      return true;
    });
    if (done == true && mounted) showMessage(context, l.connectionsRemoved);
  }

  Future<void> _continue(ManagedNetwork n) async {
    if (!await switchNetwork(context, n) || !mounted) return;
    final now = AppScope.read(context).activeManaged ?? n;
    continueNetwork(context, now);
  }

  /// The rows: each connection, with the managed network of the same
  /// cluster ID next to it; then the managed networks without one.
  List<_NetworkRow> _rows(AppController app) {
    final rows = <_NetworkRow>[];
    final linked = <String>{};
    for (final a in app.accesses) {
      final cid = a.state?.clusterId ?? '';
      final m = cid.isEmpty
          ? null
          : app.networks.where((n) => n.clusterId == cid && !linked.contains(n.id)).firstOrNull;
      if (m != null) linked.add(m.id);
      rows.add(_NetworkRow(access: a, managed: m));
    }
    for (final n in app.networks) {
      if (!linked.contains(n.id)) rows.add(_NetworkRow(managed: n));
    }
    return rows;
  }

  void _push(Widget screen) => Navigator.push(context, MaterialPageRoute<void>(builder: (_) => screen));

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final app = AppScope.of(context);
    final rows = _rows(app);
    final several = app.networks.length > 1;
    return Scaffold(
      appBar: AppBar(
        title: Text(l.connectionsTitle),
        actions: [
          IconButton(
            key: const Key('connections.checkAll'),
            tooltip: l.connectionsCheck,
            onPressed: _checking ? null : _checkOthers,
            icon: _checking ? const ButtonSpinner() : const Icon(Icons.refresh),
          ),
        ],
      ),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.symmetric(vertical: 8),
          children: [
            Constrained(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Padding(
                    padding: const EdgeInsets.fromLTRB(16, 8, 16, 8),
                    child: Text(rows.isEmpty ? l.connectionsEmpty : l.connectionsIntro),
                  ),
                  for (final r in rows)
                    _NetworkTile(
                      access: r.access,
                      managed: r.managed,
                      managingMarked: several,
                      canConnectSelf: (n) => n.usable && n.servers > 0 && app.liveAccessFor(n.clusterId, n.id) == null,
                      onUse: r.access == null ? null : () => switchToAccess(context, r.access!),
                      onManage: r.managed == null ? null : () => switchNetwork(context, r.managed!),
                      onConnectSelf: r.managed == null ? null : () => connectSelfTo(context, r.managed!),
                      onContinue: r.managed == null ? null : () => _continue(r.managed!),
                      onCheck: r.access == null ? null : () => _check(r.access!),
                      onRouting: r.access?.state == null || !app.routingOffered
                          ? null
                          : () => _push(RoutingScreen(accessId: r.access!.id, networkName: accessName(l, r.access!))),
                      onRemove: r.access == null ? null : () => _remove(r.access!),
                      onLeave: r.managed == null ? null : () => leaveNetwork(context, r.managed!),
                    ),
                  Padding(
                    padding: const EdgeInsets.fromLTRB(16, 16, 16, 4),
                    child: OutlinedButton.icon(
                      key: const Key('connections.add'),
                      onPressed: () => _push(const AcceptInviteScreen()),
                      icon: const Icon(Icons.add),
                      label: Text(l.connectionsAdd),
                    ),
                  ),
                  if (app.networksSupported) ...[
                    Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
                      child: OutlinedButton.icon(
                        key: const Key('networks.create'),
                        onPressed: () => _push(const CreateClusterScreen(another: true)),
                        icon: const Icon(Icons.dns_outlined),
                        label: Text(app.networks.isEmpty ? l.networkCreate : l.networkCreateAnother),
                      ),
                    ),
                    Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
                      child: OutlinedButton.icon(
                        key: const Key('networks.join'),
                        onPressed: () => _push(const AdminJoinScreen(another: true)),
                        icon: const Icon(Icons.add_moderator_outlined),
                        label: Text(l.networkJoin),
                      ),
                    ),
                    Padding(
                      padding: const EdgeInsets.fromLTRB(16, 4, 16, 16),
                      child: TextButton(
                        key: const Key('networks.recover'),
                        onPressed: () => _push(RecoverScreen(add: app.isAdmin)),
                        child: Text(l.networkRecover),
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// This device has a connection through the network [clusterId] that has
/// not ended.
class _NetworkTile extends StatelessWidget {
  const _NetworkTile({
    required this.access,
    required this.managed,
    required this.managingMarked,
    required this.canConnectSelf,
    required this.onUse,
    required this.onManage,
    required this.onConnectSelf,
    required this.onContinue,
    required this.onCheck,
    required this.onRouting,
    required this.onRemove,
    required this.onLeave,
  });

  final AccessEntry? access;
  final ManagedNetwork? managed;

  /// Mark the managed network the admin tabs show (with several).
  final bool managingMarked;
  final bool Function(ManagedNetwork n) canConnectSelf;
  final VoidCallback? onUse;
  final VoidCallback? onManage;
  final VoidCallback? onConnectSelf;
  final VoidCallback? onContinue;
  final VoidCallback? onCheck;

  /// Opens "What goes through the VPN" of the connection.
  final VoidCallback? onRouting;
  final VoidCallback? onRemove;
  final VoidCallback? onLeave;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final p = KvnTokens.of(context).palette;
    final a = access;
    final m = managed;
    final s = a?.state;
    final lines = <String>[];
    if (a != null && s == null) {
      lines.add(l.connectionsDamagedText);
    } else if (s != null) {
      final who = [s.clientName, s.deviceName].where((x) => x.isNotEmpty).join(' · ');
      if (who.isNotEmpty) lines.add(who);
      if (!a!.active && s.updatedAt != null) lines.add(l.connectionsAsOf(formatDateTime(l, s.updatedAt!)));
    }
    final name = a != null ? accessName(l, a) : managedName(l, m!);
    final chips = <Widget>[
      if (s != null) ...[
        StatusChip(label: l.networkConnection, tone: Tone.neutral),
        StatusChip(label: accessStatus(l, s).$1, tone: accessStatus(l, s).$2),
      ],
      if (a != null && a.active)
        StatusChip(key: const Key('connections.inUse'), label: l.connectionsInUse, tone: Tone.good),
      if (m != null) StatusChip(key: Key('networks.role.${m.id}'), label: managedStatus(l, m), tone: managedTone(m)),
      if (m != null && m.active && managingMarked)
        StatusChip(key: const Key('networks.managing'), label: l.networkManaging, tone: Tone.good),
    ];
    final unfinished = m != null && (m.setupUnfinished || (m.state != 'ready' && m.state != 'damaged'));
    final items = <PopupMenuEntry<String>>[
      if (s != null && !a!.active) PopupMenuItem(value: 'use', child: Text(l.connectionsUse)),
      if (m != null && !m.active && (m.ready || m.state == 'damaged'))
        PopupMenuItem(key: Key('networks.manage.${m.id}'), value: 'manage', child: Text(l.networkManage)),
      if (m != null && canConnectSelf(m))
        PopupMenuItem(key: Key('networks.connectSelf.${m.id}'), value: 'connectSelf', child: Text(l.connectSelfTitle)),
      if (unfinished)
        PopupMenuItem(key: Key('networks.continue.${m.id}'), value: 'continue', child: Text(l.networkContinue)),
      if (s != null) PopupMenuItem(value: 'check', child: Text(l.connectionsCheck)),
      if (onRouting != null)
        PopupMenuItem(key: Key('connections.routing.${a!.id}'), value: 'routing', child: Text(l.routingTitle)),
      if (a != null)
        PopupMenuItem(key: Key('connections.remove.${a.id}'), value: 'remove', child: Text(l.connectionsRemove)),
      if (m != null && m.state != 'takeover' && m.state != 'damaged')
        PopupMenuItem(
          key: Key('networks.leave.${m.id}'),
          value: 'leave',
          child: Text(switch (m) {
            _ when m.state == 'joining' => l.joinCancelAction,
            _ when unfinished => l.networkDrop,
            _ => l.networkLeave,
          }),
        ),
    ];
    final VoidCallback? tap = switch (a) {
      final AccessEntry x when x.state != null && !x.active => onUse,
      null when m != null && !m.active && unfinished => onContinue,
      null when m != null && !m.active => onManage,
      _ => null,
    };
    final inUse = a?.active == true || (a == null && m != null && m.active);
    return ListTile(
      key: Key(a != null ? 'connections.item.${a.id}' : 'networks.item.${m!.id}'),
      selected: a?.active == true,
      onTap: tap,
      leading: Icon(
        a == null
            ? (m!.active ? Icons.admin_panel_settings : Icons.admin_panel_settings_outlined)
            : (a.active ? Icons.radio_button_checked : Icons.radio_button_unchecked),
        color: inUse ? p.primary : p.muted,
      ),
      title: Text(name, overflow: TextOverflow.ellipsis),
      subtitle: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          for (final line in lines) Text(line),
          const SizedBox(height: 4),
          Wrap(spacing: 8, runSpacing: 4, children: chips),
        ],
      ),
      isThreeLine: true,
      trailing: items.isEmpty
          ? null
          : PopupMenuButton<String>(
              key: Key(a != null ? 'connections.menu.${a.id}' : 'networks.menu.${m!.id}'),
              onSelected: (v) => switch (v) {
                'use' => onUse?.call(),
                'manage' => onManage?.call(),
                'connectSelf' => onConnectSelf?.call(),
                'continue' => onContinue?.call(),
                'check' => onCheck?.call(),
                'routing' => onRouting?.call(),
                'remove' => onRemove?.call(),
                _ => onLeave?.call(),
              },
              itemBuilder: (_) => items,
            ),
    );
  }
}

/// The network in use on the connection screen, with a way to change it
/// in two taps (a sheet with the other connections) and to the full list.
class AccessRow extends StatelessWidget {
  const AccessRow({super.key});

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final app = AppScope.of(context);
    final profile = app.profile;
    if (profile == null) return const SizedBox.shrink();
    final p = KvnTokens.of(context).palette;
    final name = profile.clusterName.isNotEmpty ? profile.clusterName : profile.clusterId;
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Card(
        child: InkWell(
          key: const Key('connection.network'),
          borderRadius: BorderRadius.circular(kvnCardRadius),
          onTap: () => app.accesses.length > 1
              ? showAccessSheet(context)
              : Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const ConnectionsScreen())),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
            child: Row(
              children: [
                Icon(Icons.hub_outlined, color: p.muted),
                const SizedBox(width: 12),
                Expanded(child: Text(l.connectionThrough(name), style: Theme.of(context).textTheme.titleSmall)),
                Text(l.connectionChange, style: Theme.of(context).textTheme.labelLarge?.copyWith(color: p.primary)),
                Icon(Icons.unfold_more, color: p.primary),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// The sheet to switch connections: tap one to use it; "All connections"
/// opens the list (remove, add).
Future<void> showAccessSheet(BuildContext context) {
  final p = KvnTokens.of(context).palette;
  final dark = Theme.of(context).brightness == Brightness.dark;
  return showModalBottomSheet<void>(
    context: context,
    useSafeArea: true,
    isScrollControlled: true,
    backgroundColor: dark ? p.raised : p.card,
    shape: const RoundedRectangleBorder(borderRadius: BorderRadius.vertical(top: Radius.circular(kvnCardRadius))),
    builder: (sheet) {
      final l = sheet.l;
      final app = AppScope.of(sheet);
      return SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(20, 20, 20, 8),
              child: Text(l.connectionsSheetTitle, style: Theme.of(sheet).textTheme.titleMedium),
            ),
            for (final a in app.accesses)
              ListTile(
                key: Key('sheet.access.${a.id}'),
                leading: Icon(
                  a.active ? Icons.radio_button_checked : Icons.radio_button_unchecked,
                  color: a.active ? p.primary : p.muted,
                ),
                title: Text(accessName(l, a)),
                subtitle: a.state == null ? Text(l.connectionsDamaged) : Text(accessStatus(l, a.state!).$1),
                enabled: a.state != null,
                onTap: () async {
                  Navigator.pop(sheet);
                  if (!a.active) await switchToAccess(context, a);
                },
              ),
            const Divider(),
            ListTile(
              key: const Key('sheet.allConnections'),
              leading: const Icon(Icons.list),
              title: Text(l.connectionsAll),
              onTap: () {
                Navigator.pop(sheet);
                Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const ConnectionsScreen()));
              },
            ),
          ],
        ),
      );
    },
  );
}
