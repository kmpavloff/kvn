import 'package:material_ui/material_ui.dart';

import '../core/kvn_core.dart';
import '../core/models.dart';
import '../l10n/app_localizations.dart';
import '../state/app_controller.dart';
import 'admin_common.dart';
import 'clients.dart';
import 'common.dart';
import 'format.dart';
import 'messages.dart';
import 'new_device.dart';

class _ClientData {
  _ClientData(this.client, this.devices, this.usage);

  final ClientInfo client;
  final List<DeviceInfo> devices;

  /// Per-device traffic this month; null if no server answered.
  final Map<String, int>? usage;
}

/// A person: limits, traffic, devices; pause, resume, revoke; add a
/// device, a new invite, static config, revoke a device.
class ClientDetailScreen extends StatefulWidget {
  const ClientDetailScreen({super.key, required this.clientId, required this.name});

  final String clientId;
  final String name;

  @override
  State<ClientDetailScreen> createState() => _ClientDetailScreenState();
}

class _ClientDetailScreenState extends State<ClientDetailScreen> with Loading<ClientDetailScreen, _ClientData> {
  @override
  Future<_ClientData> load() async {
    final core = AppScope.read(context).core;
    final clients = ClientInfo.listFrom(await core.call('client.list'));
    final client = clients.firstWhere(
      (c) => c.id == widget.clientId,
      orElse: () => throw CoreException('not_found', 'client ${widget.clientId}'),
    );
    final devices = DeviceInfo.listFrom(await core.call('device.list', {'client': widget.clientId}));
    Map<String, int>? usage;
    try {
      final rows = UsageRow.listFrom(await core.call('usage.list'));
      usage = {};
      for (final r in rows.where((r) => r.clientId == widget.clientId)) {
        usage[r.deviceId] = (usage[r.deviceId] ?? 0) + r.up + r.down;
      }
    } on CoreException {
      usage = null;
    }
    return _ClientData(client, devices, usage);
  }

  Future<void> _setStatus(String action) async {
    final l = context.l;
    final name = data?.client.name ?? widget.name;
    if (action == 'revoke') {
      final ok = await confirm(
        context,
        title: l.clientRevokeTitle(name),
        text: l.clientRevokeText,
        action: l.clientRevoke,
        destructive: true,
      );
      if (!ok) return;
    }
    if (action == 'pause' && mounted) {
      final ok = await confirm(
        context,
        title: l.clientPauseTitle(name),
        text: l.clientPauseText,
        action: l.clientPause,
      );
      if (!ok) return;
    }
    if (!mounted) return;
    final core = AppScope.read(context).core;
    final r = await runBusy(context, () => core.call('client.$action', {'client': widget.clientId}));
    if (r != null) await reload();
  }

  Future<void> _editPolicy(ClientInfo c) async {
    final l = context.l;
    var values = PolicyValues(
      quotaGb: c.quotaBytes > 0 ? c.quotaBytes / 1e9 : null,
      expiresAt: c.expiresAt,
      maxDevices: c.maxDevices,
    );
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(l.policyTitle),
        content: SizedBox(
          width: 420,
          child: SingleChildScrollView(
            child: PolicyFields(initial: values, onChanged: (v) => values = v),
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(l.cancel)),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(l.save)),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    final core = AppScope.read(context).core;
    final r = await runBusy(
      context,
      () => core.call('client.set', {'client': widget.clientId, ...values.toRequest(clearExpiry: true)}),
    );
    if (r != null) await reload();
  }

  Future<void> _addDevice(ClientInfo c) async {
    await Navigator.push(
      context,
      MaterialPageRoute<void>(
        builder: (_) => NewDeviceScreen(clientId: c.id, clientName: c.name),
      ),
    );
    await reload();
  }

  Future<void> _deviceAction(DeviceInfo d, String action) async {
    final l = context.l;
    final core = AppScope.read(context).core;
    switch (action) {
      case 'invite':
      case 'reset':
        // Reset: a new invite for an enrolled device (reinstall, new
        // phone); the installation connected now loses access at once.
        final reset = action == 'reset';
        if (reset) {
          final ok = await confirm(
            context,
            title: l.deviceResetTitle(d.name),
            text: l.deviceResetText,
            action: l.deviceCreateInvite,
            destructive: true,
          );
          if (!ok || !mounted) return;
        }
        final r = await runBusy(context, () => core.call('device.invite', {'device': d.id, if (reset) 'reset': true}));
        if (r == null || !mounted) return;
        await Navigator.push(
          context,
          MaterialPageRoute<void>(
            builder: (_) => InviteResultScreen(deviceName: d.name, invite: InviteLink.fromJson(r)),
          ),
        );
        await reload();
      case 'links':
        final r = await runBusy(context, () => core.call('device.links', {'device': d.id}));
        if (r == null || !mounted) return;
        await Navigator.push(
          context,
          MaterialPageRoute<void>(
            builder: (_) => StaticLinksScreen(deviceName: d.name, links: StaticLink.listFrom(r['links'])),
          ),
        );
      case 'revoke':
        final ok = await confirm(
          context,
          title: l.deviceRevokeTitle(d.name),
          text: l.deviceRevokeText,
          action: l.deviceRevoke,
          destructive: true,
        );
        if (!ok || !mounted) return;
        final r = await runBusy(context, () => core.call('device.revoke', {'device': d.id}));
        if (r != null) await reload();
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return Scaffold(
      appBar: AppBar(
        title: Text(data?.client.name ?? widget.name),
        actions: [IconButton(tooltip: l.refresh, onPressed: loading ? null : reload, icon: const Icon(Icons.refresh))],
      ),
      body: SafeArea(child: loaded(context, (d) => _body(context, d))),
    );
  }

  Widget _body(BuildContext context, _ClientData d) {
    final l = context.l;
    final theme = Theme.of(context);
    final c = d.client;
    final revoked = c.status == 'revoked';
    return RefreshIndicator(
      onRefresh: reload,
      child: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Constrained(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                OverwriteNotes(
                  padding: const EdgeInsets.fromLTRB(4, 0, 4, 8),
                  test: (n) =>
                      (n.kind == 'client' && n.id == c.id) ||
                      (n.kind == 'device' && d.devices.any((x) => x.id == n.id)),
                ),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(20),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Row(
                          children: [
                            Expanded(
                              child: Text(
                                c.quotaBytes > 0
                                    ? l.trafficOfQuota(formatBytes(l, c.usedBytes), formatBytes(l, c.quotaBytes))
                                    : l.trafficUsed(formatBytes(l, c.usedBytes)),
                                style: theme.textTheme.titleMedium,
                              ),
                            ),
                            StatusChip(
                              key: const Key('client.status'),
                              label: clientStatusText(l, c.status),
                              tone: clientTone(c.status),
                            ),
                          ],
                        ),
                        if (c.period.isNotEmpty)
                          Text(l.trafficPeriod(formatPeriod(l, c.period)), style: theme.textTheme.bodySmall),
                        if (c.quotaBytes > 0) ...[
                          const SizedBox(height: 8),
                          LinearProgressIndicator(
                            value: (c.usedBytes / c.quotaBytes).clamp(0, 1).toDouble(),
                            minHeight: 6,
                          ),
                        ],
                        const SizedBox(height: 12),
                        InfoRow(
                          label: l.policyQuota,
                          value: c.quotaBytes > 0 ? formatBytes(l, c.quotaBytes) : l.noLimit,
                        ),
                        InfoRow(
                          label: l.policyDevices,
                          value: c.maxDevices > 0 ? '${c.devices} / ${c.maxDevices}' : '${c.devices}',
                        ),
                        InfoRow(
                          label: l.policyExpiry,
                          value: c.expiresAt == null ? l.noExpiry : formatDate(l, c.expiresAt!),
                        ),
                        if (c.policyMissing)
                          Text(l.reasonSetupIncomplete, style: TextStyle(color: theme.colorScheme.error)),
                        if (!revoked) ...[
                          const SizedBox(height: 8),
                          Wrap(
                            spacing: 8,
                            runSpacing: 8,
                            children: [
                              OutlinedButton.icon(
                                onPressed: () => _editPolicy(c),
                                icon: const Icon(Icons.tune),
                                label: Text(l.policyEdit),
                              ),
                              if (c.status == 'active')
                                OutlinedButton.icon(
                                  key: const Key('client.pause'),
                                  onPressed: () => _setStatus('pause'),
                                  icon: const Icon(Icons.pause_circle_outline),
                                  label: Text(l.clientPause),
                                ),
                              if (c.status == 'paused')
                                FilledButton.tonalIcon(
                                  key: const Key('client.resume'),
                                  onPressed: () => _setStatus('resume'),
                                  icon: const Icon(Icons.play_circle_outline),
                                  label: Text(l.clientResume),
                                ),
                              OutlinedButton.icon(
                                key: const Key('client.revoke'),
                                style: OutlinedButton.styleFrom(foregroundColor: theme.colorScheme.error),
                                onPressed: () => _setStatus('revoke'),
                                icon: const Icon(Icons.block),
                                label: Text(l.clientRevoke),
                              ),
                            ],
                          ),
                        ] else
                          Padding(padding: const EdgeInsets.only(top: 8), child: Text(l.clientRevokedNote)),
                      ],
                    ),
                  ),
                ),
                SectionTitle(l.devicesTitle),
                if (d.devices.isEmpty)
                  Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
                    child: Text(l.devicesEmpty),
                  ),
                for (final dev in d.devices)
                  Card(
                    margin: const EdgeInsets.only(bottom: 8),
                    child: ListTile(
                      key: Key('device.${dev.name}'),
                      leading: Icon(switch (dev.type) {
                        'router' => Icons.router_outlined,
                        'third-party' => Icons.apps_outlined,
                        _ => Icons.smartphone,
                      }),
                      title: Text(dev.name),
                      subtitle: Text(_deviceLine(l, dev, d.usage?[dev.id])),
                      trailing: revoked
                          ? null
                          : PopupMenuButton<String>(
                              key: Key('device.${dev.name}.menu'),
                              onSelected: (a) => _deviceAction(dev, a),
                              itemBuilder: (_) => [
                                if (dev.type == 'app' && dev.enrolledAt == null)
                                  PopupMenuItem(value: 'invite', child: Text(l.deviceNewInvite)),
                                if (dev.type == 'app' && dev.enrolledAt != null)
                                  PopupMenuItem(
                                    key: Key('device.${dev.name}.reset'),
                                    value: 'reset',
                                    child: Text(l.deviceResetInvite),
                                  ),
                                if (dev.type != 'app') PopupMenuItem(value: 'links', child: Text(l.deviceShowConfig)),
                                PopupMenuItem(value: 'revoke', child: Text(l.deviceRevoke)),
                              ],
                            ),
                    ),
                  ),
                if (!revoked) ...[
                  const SizedBox(height: 8),
                  FilledButton.icon(
                    key: const Key('device.add'),
                    onPressed: () => _addDevice(c),
                    icon: const Icon(Icons.add),
                    label: Text(l.deviceAdd),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }

  String _deviceLine(AppLocalizations l, DeviceInfo d, int? traffic) {
    final parts = <String>[];
    if (d.type == 'app') {
      if (d.enrolledAt != null) {
        parts.add(l.deviceEnrolledAt(formatDate(l, d.enrolledAt!)));
      } else if (d.inviteExpiresAt != null && d.inviteExpiresAt!.isAfter(DateTime.now())) {
        parts.add(l.deviceInvitedUntil(formatDateTime(l, d.inviteExpiresAt!)));
      } else {
        parts.add(l.deviceInviteExpired);
      }
      if (d.enrollConflict) parts.add(l.deviceEnrollConflict);
    } else {
      parts.add(d.type == 'router' ? l.deviceTypeRouter : l.deviceTypeOther);
    }
    if (!d.allowed) parts.add(blockReasonText(l, d.blockReason));
    if (traffic != null) parts.add(l.trafficThisMonth(formatBytes(l, traffic)));
    return parts.join(' · ');
  }
}
