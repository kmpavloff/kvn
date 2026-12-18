import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../l10n/app_localizations.dart';
import '../state/app_controller.dart';
import 'accept_invite.dart';
import 'common.dart';
import 'format.dart';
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

/// "Connections": every network this device can connect through, the one
/// in use marked, with a status (the others' as of their last check; they
/// are checked when the screen opens). Tap: use it (a question only while
/// the VPN is on); the menu: check now, remove (with a question); at the
/// bottom: add one by invitation.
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

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final app = AppScope.of(context);
    final list = app.accesses;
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
                    child: Text(list.isEmpty ? l.connectionsEmpty : l.connectionsIntro),
                  ),
                  for (final a in list)
                    _AccessTile(
                      access: a,
                      yours: app.isAdmin && a.state != null && a.state!.clusterId == app.cluster?.id,
                      onTap: () => switchToAccess(context, a),
                      onCheck: () => _check(a),
                      onRemove: () => _remove(a),
                    ),
                  Padding(
                    padding: const EdgeInsets.all(16),
                    child: OutlinedButton.icon(
                      key: const Key('connections.add'),
                      onPressed: () =>
                          Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const AcceptInviteScreen())),
                      icon: const Icon(Icons.add),
                      label: Text(l.connectionsAdd),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _AccessTile extends StatelessWidget {
  const _AccessTile({
    required this.access,
    required this.yours,
    required this.onTap,
    required this.onCheck,
    required this.onRemove,
  });

  final AccessEntry access;
  final bool yours;
  final VoidCallback onTap;
  final VoidCallback onCheck;
  final VoidCallback onRemove;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final p = KvnTokens.of(context).palette;
    final a = access;
    final s = a.state;
    final lines = <String>[];
    if (s == null) {
      lines.add(l.connectionsDamagedText);
    } else {
      final who = [s.clientName, s.deviceName].where((x) => x.isNotEmpty).join(' · ');
      if (who.isNotEmpty) lines.add(who);
      if (!a.active && s.updatedAt != null) lines.add(l.connectionsAsOf(formatDateTime(l, s.updatedAt!)));
    }
    final status = s == null ? (l.connectionsDamaged, Tone.bad) : accessStatus(l, s);
    return ListTile(
      key: Key('connections.item.${a.id}'),
      selected: a.active,
      onTap: s == null || a.active ? null : onTap,
      leading: Icon(
        a.active ? Icons.radio_button_checked : Icons.radio_button_unchecked,
        color: a.active ? p.primary : p.muted,
      ),
      title: Row(
        children: [
          Flexible(child: Text(accessName(l, a), overflow: TextOverflow.ellipsis)),
          if (yours) ...[const SizedBox(width: 8), StatusChip(label: l.connectionsYours, tone: Tone.neutral)],
        ],
      ),
      subtitle: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          for (final line in lines) Text(line),
          const SizedBox(height: 4),
          Wrap(
            spacing: 8,
            children: [
              if (s != null) StatusChip(label: status.$1, tone: status.$2),
              if (a.active) StatusChip(key: const Key('connections.inUse'), label: l.connectionsInUse, tone: Tone.good),
            ],
          ),
        ],
      ),
      isThreeLine: true,
      trailing: PopupMenuButton<String>(
        key: Key('connections.menu.${a.id}'),
        onSelected: (v) => switch (v) {
          'use' => onTap(),
          'check' => onCheck(),
          _ => onRemove(),
        },
        itemBuilder: (_) => [
          if (s != null && !a.active) PopupMenuItem(value: 'use', child: Text(l.connectionsUse)),
          if (s != null) PopupMenuItem(value: 'check', child: Text(l.connectionsCheck)),
          PopupMenuItem(key: Key('connections.remove.${a.id}'), value: 'remove', child: Text(l.connectionsRemove)),
        ],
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
