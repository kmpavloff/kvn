import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../core/kvn_core.dart';
import '../core/models.dart';
import '../l10n/app_localizations.dart';
import '../state/app_controller.dart';
import 'add_server.dart';
import 'admin_common.dart';
import 'common.dart';
import 'format.dart';
import 'messages.dart';
import 'server_upgrade.dart';
import 'theme.dart';

/// The second line of a server's card (docs/M3.md, 6.5): how it is and
/// whether it exchanges with the others, in one short phrase, with a tone.
/// [health] is null while server.status is still running.
(String, Tone)? serverLine(AppLocalizations l, ServerInfo s, ServerHealth? health) {
  final h = health;
  if (h == null) return null;
  String age(int sec) => formatAge(l, sec);
  // A server this device cannot log in to is managed inside VLESS like any
  // other (docs/M3.md, 7.7); only when that is not possible either (its
  // agent is older, or no channel) it is "not managed from here".
  if (h.problem == 'not_managed') {
    return (h.hasVia ? l.serversNotManagedVia(h.viaName, age(h.viaAgeSec)) : l.serversNotManaged, Tone.neutral);
  }
  if (h.problem.isNotEmpty) {
    return h.hasVia
        ? (l.serversNotRespondingVia(h.viaName, age(h.viaAgeSec)), Tone.warn)
        : (l.serversNotResponding, Tone.bad);
  }
  if (h.hasHealth && !h.xrayRunning) return (l.serverXrayDown, Tone.bad);
  if (h.outdated) return (l.serversOutdated, Tone.warn);
  return peersLine(l, h);
}

/// The exchange with the neighbours: the first one that fails, else one
/// still syncing, else "in sync" ("works" without neighbours).
(String, Tone) peersLine(AppLocalizations l, ServerHealth h) {
  for (final p in h.peers) {
    if (p.error.isEmpty) continue;
    final last = p.lastSync;
    if (last == null) return (l.serversNoExchangeYet(p.name), Tone.warn);
    return (l.serversNoExchange(p.name, formatAge(l, h.peersAt.difference(last).inSeconds)), Tone.warn);
  }
  for (final p in h.peers) {
    if (!p.inSync) return (l.serversSyncing(p.name), Tone.neutral);
  }
  return (h.peers.isEmpty ? l.serverHealthy : l.serversInSync, Tone.good);
}

/// The cluster's servers (server.list, no network) with their role, then
/// how each is and whether it is in sync (server.status, which asks the
/// servers: it fills in when it comes).
class ServersScreen extends StatefulWidget {
  const ServersScreen({super.key});

  @override
  State<ServersScreen> createState() => _ServersScreenState();
}

class _ServersScreenState extends State<ServersScreen> with Loading<ServersScreen, List<ServerInfo>> {
  Map<String, ServerHealth>? _health;
  int _healthRun = 0;

  @override
  Future<List<ServerInfo>> load() async {
    final core = AppScope.read(context).core;
    final list = ServerInfo.listFrom(await core.call('server.list'));
    if (list.isNotEmpty) unawaited(_loadHealth(core));
    return list;
  }

  Future<void> _loadHealth(KvnCore core) async {
    final run = ++_healthRun;
    try {
      final list = ServerHealth.listFrom(await core.call('server.status'));
      if (!mounted || run != _healthRun) return;
      setState(() => _health = {for (final h in list) h.name: h});
    } catch (_) {
      // The cards keep what they showed; the detail screen says why.
    }
  }

  Future<void> _add() async {
    await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const AddServerScreen()));
    await reload();
  }

  Future<void> _upgradeAll(List<ServerInfo> servers) async {
    final l = context.l;
    final ok = await confirm(
      context,
      title: l.serverUpgradeAllTitle,
      text: l.serverUpgradeText,
      action: l.serverUpgradeStart,
    );
    if (!ok || !mounted) return;
    await Navigator.push(
      context,
      MaterialPageRoute<void>(
        builder: (_) => ServerUpgradeScreen(
          servers: [
            for (final s in servers)
              if (s.managed) s.name,
          ],
          all: true,
        ),
      ),
    );
    await reload();
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final app = AppScope.of(context);
    // A helper cannot log in to servers: no setup, no upgrade (no_ssh_key).
    final helper = app.cluster?.ssh == false;
    // A device that is not the main one, and no server answers it: maybe
    // the network moved to a new key (docs/ADMINS.md, 12.4).
    final h = _health;
    final noneAnswers =
        app.cluster?.root == false &&
        h != null &&
        h.isNotEmpty &&
        h.values.every((x) => x.problem == 'unreachable' || x.problem == 'not_managed');
    return Scaffold(
      appBar: AppBar(
        title: NetworkTitle(title: l.navServers),
        actions: [IconButton(tooltip: l.refresh, onPressed: loading ? null : reload, icon: const Icon(Icons.refresh))],
      ),
      floatingActionButton: (data?.isNotEmpty ?? false) && !helper
          ? FloatingActionButton.extended(
              heroTag: 'fab.servers',
              key: const Key('servers.add'),
              onPressed: _add,
              icon: const Icon(Icons.add),
              label: Text(l.serverAddTitle),
            )
          : null,
      body: SafeArea(
        child: loaded(
          context,
          (servers) => servers.isEmpty
              ? EmptyState(
                  icon: Icons.dns_outlined,
                  title: l.serversEmptyTitle,
                  text: helper ? l.serversHelperNote : l.serversEmptyText,
                  action: helper
                      ? null
                      : FilledButton.icon(
                          key: const Key('servers.addFirst'),
                          onPressed: _add,
                          icon: const Icon(Icons.add),
                          label: Text(l.serverAddTitle),
                        ),
                )
              : RefreshIndicator(
                  onRefresh: reload,
                  child: ListView(
                    padding: const EdgeInsets.fromLTRB(16, 8, 16, 96),
                    children: [
                      if (app.adminAccessLost)
                        const Constrained(
                          child: Padding(padding: EdgeInsets.only(bottom: 8), child: LostAccessCard()),
                        )
                      else if (noneAnswers)
                        const Constrained(
                          child: Padding(padding: EdgeInsets.only(bottom: 8), child: LostAccessCard(maybe: true)),
                        ),
                      Constrained(
                        child: OverwriteNotes(
                          padding: const EdgeInsets.fromLTRB(4, 0, 4, 8),
                          test: (n) => n.kind == 'node',
                        ),
                      ),
                      for (final s in servers) Constrained(child: _card(context, s)),
                      if (servers.length == 1)
                        Constrained(
                          child: Padding(
                            key: const Key('servers.oneHint'),
                            padding: const EdgeInsets.fromLTRB(4, 8, 4, 0),
                            child: Row(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Icon(Icons.lightbulb_outline, size: 18, color: p.muted),
                                const SizedBox(width: 8),
                                Expanded(
                                  child: Text(
                                    l.serversOneHint,
                                    style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                      if (helper)
                        Constrained(
                          child: Padding(
                            key: const Key('servers.helperNote'),
                            padding: const EdgeInsets.fromLTRB(4, 12, 4, 0),
                            child: Row(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Icon(Icons.info_outline, size: 18, color: p.muted),
                                const SizedBox(width: 8),
                                Expanded(
                                  child: Text(
                                    l.serversHelperNote,
                                    style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                      if (servers.any((s) => s.managed))
                        Constrained(
                          child: Padding(
                            padding: const EdgeInsets.only(top: 16),
                            child: Align(
                              alignment: Alignment.centerLeft,
                              child: TextButton.icon(
                                key: const Key('servers.upgradeAll'),
                                onPressed: () => _upgradeAll(servers),
                                icon: const Icon(Icons.system_update_alt),
                                label: Text(l.serversUpgradeAll),
                              ),
                            ),
                          ),
                        ),
                    ],
                  ),
                ),
        ),
      ),
    );
  }

  Widget _card(BuildContext context, ServerInfo s) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final line = serverLine(l, s, _health?[s.name]);
    final addr = s.address.isEmpty ? s.host : '${s.address}:${s.vlessPort}';
    final (Color dot, Color text) = switch (line?.$2) {
      Tone.good => (p.good, p.muted),
      Tone.warn => (p.warn, p.onWarnSoft),
      Tone.bad => (p.bad, p.bad),
      _ => (p.outline, p.muted),
    };
    return Card(
      margin: const EdgeInsets.only(bottom: 8),
      clipBehavior: Clip.antiAlias,
      child: ListTile(
        key: Key('server.${s.name}'),
        leading: Icon(s.managed ? Icons.dns : Icons.dns_outlined),
        title: Text(s.name),
        subtitle: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (addr.isNotEmpty) Text(addr),
            const SizedBox(height: 2),
            Row(
              key: Key('server.${s.name}.line'),
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Container(
                  width: 8,
                  height: 8,
                  margin: const EdgeInsets.only(top: 5),
                  decoration: BoxDecoration(color: dot, shape: BoxShape.circle),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(line?.$1 ?? l.serverChecking, style: theme.textTheme.bodySmall?.copyWith(color: text)),
                ),
              ],
            ),
          ],
        ),
        trailing: StatusChip(label: serverStatusText(l, s.status), tone: s.status == 'active' ? Tone.good : Tone.warn),
        onTap: () async {
          await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => ServerDetailScreen(server: s)));
          await reload();
        },
      ),
    );
  }
}

/// A server: its health (server.status, possibly from a neighbour's
/// report), its exchange with each neighbour, what is known locally, and
/// the admin's actions: its role for clients (server.set), the agent
/// upgrade (server.upgrade) and removal (server.remove).
class ServerDetailScreen extends StatefulWidget {
  const ServerDetailScreen({super.key, required this.server});

  final ServerInfo server;

  @override
  State<ServerDetailScreen> createState() => _ServerDetailScreenState();
}

class _ServerDetailScreenState extends State<ServerDetailScreen> with Loading<ServerDetailScreen, ServerHealth?> {
  late String _status = widget.server.status;

  @override
  Future<ServerHealth?> load() async {
    final list = ServerHealth.listFrom(
      await AppScope.read(context).core.call('server.status', {'name': widget.server.name}),
    );
    return list.isEmpty ? null : list.firstWhere((h) => h.name == widget.server.name, orElse: () => list.first);
  }

  /// Runs a change; on last_server asks [lastText] and repeats it with
  /// force. Returns the result, or null (cancelled or failed: the error is
  /// shown).
  Future<T?> _withForce<T>(String lastText, Future<T> Function(bool force) action) async {
    try {
      return await _busy(() => action(false));
    } on CoreException catch (e) {
      if (e.code != ErrorCode.lastServer || !mounted) {
        if (mounted) showError(context, e);
        return null;
      }
    }
    if (!mounted) return null;
    final l = context.l;
    final ok = await confirm(
      context,
      title: l.serverLastTitle,
      text: lastText,
      action: l.serverContinue,
      destructive: true,
    );
    if (!ok || !mounted) return null;
    try {
      return await _busy(() => action(true));
    } catch (e) {
      if (mounted) showError(context, e);
      return null;
    }
  }

  /// A blocking spinner around [action]; errors pass through.
  Future<T> _busy<T>(Future<T> Function() action) async {
    final nav = Navigator.of(context, rootNavigator: true);
    unawaited(
      showDialog<void>(
        context: context,
        barrierDismissible: false,
        builder: (_) => const PopScope(canPop: false, child: Center(child: CircularProgressIndicator())),
      ),
    );
    try {
      return await action();
    } finally {
      nav.pop();
    }
  }

  Future<void> _setStatus(String status) async {
    final l = context.l;
    final app = AppScope.read(context);
    final r = await _withForce(
      l.serverLastSetText,
      (force) => app.core.call('server.set', {'name': widget.server.name, 'status': status, if (force) 'force': true}),
    );
    if (r == null || !mounted) return;
    setState(() => _status = ServerInfo.fromJson(r).status.isEmpty ? status : ServerInfo.fromJson(r).status);
    showMessage(context, l.serverSaved);
  }

  Future<void> _upgrade() async {
    final l = context.l;
    final name = widget.server.name;
    final ok = await confirm(
      context,
      title: l.serverUpgradeTitle(name),
      text: l.serverUpgradeText,
      action: l.serverUpgradeStart,
    );
    if (!ok || !mounted) return;
    await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => ServerUpgradeScreen(servers: [name])));
    if (mounted) await reload();
  }

  Future<void> _remove() async {
    final compromised = await showRemoveDialog(context, widget.server.name);
    if (compromised == null || !mounted) return;
    final l = context.l;
    final app = AppScope.read(context);
    final r = await _withForce(
      l.serverLastRemoveText,
      (force) => app.core.call('server.remove', {
        'name': widget.server.name,
        if (compromised) 'compromised': true,
        if (force) 'force': true,
      }),
    );
    if (r == null || !mounted) return;
    unawaited(app.reloadCluster());
    final res = ServerRemoved.fromJson(r);
    if (res.compromised || res.warnings.isNotEmpty) {
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          key: const Key('server.removed'),
          title: Text(l.serverRemovedTitle(widget.server.name)),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                if (res.compromised) Text(l.serverRemovedCompromisedText(res.devices)),
                if (res.warnings.isNotEmpty) ...[
                  if (res.compromised) const SizedBox(height: 12),
                  Text(l.serverRemovedNotes, style: Theme.of(ctx).textTheme.labelLarge),
                  for (final w in res.warnings) Text(w, style: Theme.of(ctx).textTheme.bodySmall),
                ],
              ],
            ),
          ),
          actions: [FilledButton(onPressed: () => Navigator.pop(ctx), child: Text(l.done))],
        ),
      );
    }
    if (mounted) Navigator.pop(context);
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final s = widget.server;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    return Scaffold(
      appBar: AppBar(
        title: Text(s.name),
        actions: [IconButton(tooltip: l.refresh, onPressed: loading ? null : reload, icon: const Icon(Icons.refresh))],
      ),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Constrained(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  OverwriteNotes(
                    padding: const EdgeInsets.only(bottom: 8),
                    test: (n) => n.kind == 'node' && n.id == s.nodeId,
                  ),
                  _healthCard(context),
                  if (data?.peers.isNotEmpty ?? false) ...[const SizedBox(height: 16), _syncCard(context, data!)],
                  if (!s.managed) ...[
                    const SizedBox(height: 12),
                    Text(
                      l.serverNotManagedNote,
                      key: const Key('server.notManaged'),
                      style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
                    ),
                  ],
                  const SizedBox(height: 16),
                  _roleCard(context),
                  const SizedBox(height: 16),
                  Card(
                    child: Padding(
                      padding: const EdgeInsets.all(16),
                      child: Column(
                        children: [
                          InfoRow(label: l.serverStatus, value: serverStatusText(l, _status)),
                          if (s.host.isNotEmpty) InfoRow(label: l.serverSsh, value: '${s.host}:${s.sshPort}'),
                          if (s.address.isNotEmpty)
                            InfoRow(label: l.serverAddress, value: '${s.address}:${s.vlessPort}'),
                          if (s.sni.isNotEmpty) InfoRow(label: l.serverSni, value: s.sni),
                          if (s.hostKey.isNotEmpty) InfoRow(label: l.serverHostKey, value: s.hostKey, mono: true),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 24),
                  if (s.managed) ...[
                    OutlinedButton.icon(
                      key: const Key('server.upgrade'),
                      onPressed: _upgrade,
                      icon: const Icon(Icons.system_update_alt),
                      label: Text(l.serverUpgrade),
                    ),
                    const SizedBox(height: 12),
                  ],
                  OutlinedButton.icon(
                    key: const Key('server.remove'),
                    style: OutlinedButton.styleFrom(foregroundColor: theme.colorScheme.error),
                    onPressed: _remove,
                    icon: const Icon(Icons.delete_outline),
                    label: Text(l.serverRemove),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  /// The role for clients: the current one is not offered.
  Widget _roleCard(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final options = [
      ('active', Icons.play_circle_outline, l.serverSetActive, l.serverSetActiveText),
      ('excluded', Icons.block, l.serverSetExcluded, l.serverSetExcludedText),
      ('retiring', Icons.low_priority, l.serverSetRetiring, l.serverSetRetiringText),
    ];
    return Card(
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 8),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 8, 16, 4),
              child: Text(l.serverRoleTitle, style: theme.textTheme.titleSmall),
            ),
            for (final (status, icon, title, text) in options)
              if (status != _status)
                ListTile(
                  key: Key('server.set.$status'),
                  leading: Icon(icon, color: p.muted),
                  title: Text(title),
                  subtitle: Text(text),
                  onTap: () => _setStatus(status),
                ),
          ],
        ),
      ),
    );
  }

  Widget _syncCard(BuildContext context, ServerHealth h) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    return Card(
      key: const Key('server.sync'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(l.serverSyncTitle, style: theme.textTheme.titleSmall),
            const SizedBox(height: 8),
            for (final peer in h.peers)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 4),
                child: Row(
                  key: Key('server.peer.${peer.name}'),
                  children: [
                    Container(
                      width: 8,
                      height: 8,
                      decoration: BoxDecoration(
                        color: peer.error.isNotEmpty ? p.warn : (peer.inSync ? p.good : p.outline),
                        shape: BoxShape.circle,
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(child: Text(peer.name, style: theme.textTheme.bodyMedium)),
                    Flexible(
                      child: Text(
                        _peerText(l, h, peer),
                        textAlign: TextAlign.end,
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: peer.error.isNotEmpty ? p.onWarnSoft : p.muted,
                        ),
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

  String _peerText(AppLocalizations l, ServerHealth h, PeerSync peer) {
    final last = peer.lastSync;
    final age = last == null ? '' : formatAge(l, h.peersAt.difference(last).inSeconds);
    if (peer.error.isNotEmpty) return last == null ? l.serverPeerNever : l.serverPeerFailing(age);
    if (!peer.inSync || last == null) return l.serverPeerSyncing;
    return l.serverPeerInSync(age);
  }

  Widget _healthCard(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final h = data;
    if (h == null) {
      return Card(
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: error != null
              ? InlineError(error: error!)
              : Row(children: [const ButtonSpinner(), const SizedBox(width: 12), Text(l.serverChecking)]),
        ),
      );
    }
    final ok = h.problem.isEmpty && h.xrayRunning;
    final tone = ok
        ? (h.outdated ? Tone.warn : Tone.good)
        : (h.hasVia || h.problem == 'not_managed' ? Tone.warn : Tone.bad);
    final (bg, fg) = tone.colors(context);
    return Card(
      key: const Key('server.health'),
      color: bg,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(ok ? Icons.check_circle : Icons.error_outline, color: fg),
                const SizedBox(width: 12),
                Expanded(
                  child: Text(switch (h.problem) {
                    'unreachable' => l.serverUnreachable,
                    'agent_error' => l.serverAgentError,
                    'not_managed' => l.serversNotManaged,
                    _ => ok ? l.serverHealthy : l.serverXrayDown,
                  }, style: theme.textTheme.titleMedium?.copyWith(color: fg)),
                ),
              ],
            ),
            if (h.hasVia) ...[
              const SizedBox(height: 4),
              Text(
                l.serverVia(h.viaName, formatAge(l, h.viaAgeSec)),
                style: theme.textTheme.bodySmall?.copyWith(color: fg),
              ),
            ],
            if (h.outdated) ...[
              const SizedBox(height: 4),
              Text(
                l.serverOutdatedNote,
                key: const Key('server.outdated'),
                style: theme.textTheme.bodySmall?.copyWith(color: fg),
              ),
            ],
            if (h.lacksNetworkRules) ...[
              const SizedBox(height: 4),
              Text(
                l.serverNoRoutingNote,
                key: const Key('server.noRouting'),
                style: theme.textTheme.bodySmall?.copyWith(color: fg),
              ),
            ],
            if (h.hasHealth) ...[
              const SizedBox(height: 8),
              DefaultTextStyle.merge(
                style: TextStyle(color: fg),
                child: Column(
                  children: [
                    InfoRow(label: l.serverUsers, value: '${h.xrayUsers}'),
                    InfoRow(label: l.serverCpu, value: '${h.cpuPercent.toStringAsFixed(0)} %'),
                    InfoRow(
                      label: l.serverMemory,
                      value: '${formatBytes(l, h.memUsed)} / ${formatBytes(l, h.memTotal)}',
                    ),
                    InfoRow(
                      label: l.serverDisk,
                      value: '${formatBytes(l, h.diskUsed)} / ${formatBytes(l, h.diskTotal)}',
                    ),
                    InfoRow(label: l.serverUptime, value: formatDuration(l, h.uptimeSec)),
                    InfoRow(label: l.serverVersions, value: 'kvn ${h.agentVersion} · xray ${h.xrayVersion}'),
                    if (h.path.isNotEmpty)
                      InfoRow(
                        key: const Key('server.channel'),
                        label: l.serverChannel,
                        value: h.path == 'vless' ? l.serverChannelVless : l.serverChannelSsh,
                      ),
                  ],
                ),
              ),
            ],
            if (h.error.isNotEmpty && !h.hasVia && h.problem != 'not_managed')
              Text(h.error, style: theme.textTheme.bodySmall?.copyWith(color: fg)),
          ],
        ),
      ),
    );
  }
}

/// Asks to confirm removing a server, with the "may have been broken
/// into" choice explained in plain words. Returns null (cancelled) or
/// whether to remove it as compromised.
Future<bool?> showRemoveDialog(BuildContext context, String name) {
  var compromised = false;
  return showDialog<bool>(
    context: context,
    builder: (ctx) => StatefulBuilder(
      builder: (ctx, setInner) {
        final l = ctx.l;
        final theme = Theme.of(ctx);
        final p = KvnTokens.of(ctx).palette;
        return AlertDialog(
          key: const Key('server.removeDialog'),
          title: Text(l.serverRemoveTitle(name)),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(l.serverRemoveText),
                const SizedBox(height: 12),
                CheckboxListTile(
                  key: const Key('server.removeCompromised'),
                  contentPadding: EdgeInsets.zero,
                  controlAffinity: ListTileControlAffinity.leading,
                  isThreeLine: true,
                  value: compromised,
                  onChanged: (v) => setInner(() => compromised = v ?? false),
                  title: Text(l.serverRemoveCompromised),
                  subtitle: Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text(
                      l.serverRemoveCompromisedText,
                      style: theme.textTheme.bodySmall?.copyWith(color: compromised ? p.text : p.muted),
                    ),
                  ),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx), child: Text(l.cancel)),
            FilledButton(
              key: const Key('server.removeConfirm'),
              style: FilledButton.styleFrom(
                backgroundColor: theme.colorScheme.error,
                foregroundColor: theme.colorScheme.onError,
              ),
              onPressed: () => Navigator.pop(ctx, compromised),
              child: Text(l.remove),
            ),
          ],
        );
      },
    ),
  );
}
