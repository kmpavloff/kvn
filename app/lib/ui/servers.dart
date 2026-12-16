import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../state/app_controller.dart';
import 'add_server.dart';
import 'common.dart';
import 'format.dart';
import 'messages.dart';

/// The cluster's servers (server.list, no network) with their state.
class ServersScreen extends StatefulWidget {
  const ServersScreen({super.key});

  @override
  State<ServersScreen> createState() => _ServersScreenState();
}

class _ServersScreenState extends State<ServersScreen> with Loading<ServersScreen, List<ServerInfo>> {
  @override
  Future<List<ServerInfo>> load() async => ServerInfo.listFrom(await AppScope.read(context).core.call('server.list'));

  Future<void> _add() async {
    await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const AddServerScreen()));
    await reload();
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return Scaffold(
      appBar: AppBar(
        title: Text(l.navServers),
        actions: [IconButton(tooltip: l.refresh, onPressed: loading ? null : reload, icon: const Icon(Icons.refresh))],
      ),
      floatingActionButton: (data?.isNotEmpty ?? false)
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
                  text: l.serversEmptyText,
                  action: FilledButton.icon(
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
                      for (final s in servers)
                        Constrained(
                          child: Card(
                            margin: const EdgeInsets.only(bottom: 8),
                            clipBehavior: Clip.antiAlias,
                            child: ListTile(
                              key: Key('server.${s.name}'),
                              leading: const Icon(Icons.dns),
                              title: Text(s.name),
                              subtitle: Text(s.address.isEmpty ? s.host : '${s.address}:${s.vlessPort}'),
                              trailing: StatusChip(
                                label: serverStatusText(l, s.status),
                                tone: s.status == 'active' ? Tone.good : Tone.warn,
                              ),
                              onTap: () async {
                                await Navigator.push(
                                  context,
                                  MaterialPageRoute<void>(builder: (_) => ServerDetailScreen(server: s)),
                                );
                                await reload();
                              },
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
}

/// A server: what is known locally, its live health (server.status) and
/// removal.
class ServerDetailScreen extends StatefulWidget {
  const ServerDetailScreen({super.key, required this.server});

  final ServerInfo server;

  @override
  State<ServerDetailScreen> createState() => _ServerDetailScreenState();
}

class _ServerDetailScreenState extends State<ServerDetailScreen> with Loading<ServerDetailScreen, ServerHealth?> {
  @override
  Future<ServerHealth?> load() async {
    final list = ServerHealth.listFrom(
      await AppScope.read(context).core.call('server.status', {'name': widget.server.name}),
    );
    return list.isEmpty ? null : list.first;
  }

  Future<void> _remove() async {
    final l = context.l;
    var uninstall = false;
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setInner) => AlertDialog(
          title: Text(l.serverRemoveTitle(widget.server.name)),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(l.serverRemoveText),
              const SizedBox(height: 8),
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                value: uninstall,
                onChanged: (v) => setInner(() => uninstall = v ?? false),
                title: Text(l.serverRemoveUninstall),
              ),
            ],
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(l.cancel)),
            FilledButton(
              style: FilledButton.styleFrom(
                backgroundColor: Theme.of(ctx).colorScheme.error,
                foregroundColor: Theme.of(ctx).colorScheme.onError,
              ),
              onPressed: () => Navigator.pop(ctx, true),
              child: Text(l.remove),
            ),
          ],
        ),
      ),
    );
    if (ok != true || !mounted) return;
    final app = AppScope.read(context);
    final done = await runBusy(context, () async {
      await app.core.call('server.remove', {'name': widget.server.name, 'uninstall': uninstall});
      await app.reloadCluster();
      return true;
    });
    if (done == true && mounted) Navigator.pop(context);
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final s = widget.server;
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
                  _healthCard(context),
                  const SizedBox(height: 16),
                  Card(
                    child: Padding(
                      padding: const EdgeInsets.all(16),
                      child: Column(
                        children: [
                          InfoRow(label: l.serverStatus, value: serverStatusText(l, s.status)),
                          InfoRow(label: l.serverSsh, value: '${s.host}:${s.sshPort}'),
                          InfoRow(label: l.serverAddress, value: '${s.address}:${s.vlessPort}'),
                          InfoRow(label: l.serverSni, value: s.sni),
                          InfoRow(label: l.serverHostKey, value: s.hostKey, mono: true),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 24),
                  OutlinedButton.icon(
                    key: const Key('server.remove'),
                    style: OutlinedButton.styleFrom(foregroundColor: Theme.of(context).colorScheme.error),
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
    final (bg, fg) = (ok ? Tone.good : Tone.bad).colors(context);
    return Card(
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
                  ],
                ),
              ),
            ],
            if (h.error.isNotEmpty) Text(h.error, style: theme.textTheme.bodySmall?.copyWith(color: fg)),
          ],
        ),
      ),
    );
  }
}
