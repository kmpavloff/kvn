import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../platform.dart';
import '../state/app_controller.dart';
import 'common.dart';
import 'format.dart';
import 'messages.dart';
import 'settings.dart';

/// The client screen: access state in plain words, the connect button,
/// servers, traffic and quota, expiry.
class ConnectionScreen extends StatefulWidget {
  const ConnectionScreen({super.key, this.standalone = false});

  /// The only screen (client-only app): settings live in the app bar.
  final bool standalone;

  @override
  State<ConnectionScreen> createState() => _ConnectionScreenState();
}

class _ConnectionScreenState extends State<ConnectionScreen> {
  bool _refreshing = false;
  bool _switching = false;

  Future<void> _refresh() async {
    setState(() => _refreshing = true);
    try {
      await AppScope.read(context).refreshProfile();
    } catch (e) {
      if (mounted) showError(context, e);
    } finally {
      if (mounted) setState(() => _refreshing = false);
    }
  }

  Future<void> _toggle(AppController app) async {
    setState(() => _switching = true);
    try {
      if (app.vpn.state == 'running' || app.vpn.state == 'starting') {
        await app.disconnectVpn();
      } else {
        await app.connectVpn();
      }
    } catch (e) {
      if (mounted) showError(context, e);
    } finally {
      if (mounted) setState(() => _switching = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final app = AppScope.of(context);
    final p = app.profile;
    return Scaffold(
      appBar: AppBar(
        title: Text(p?.clusterName.isNotEmpty == true ? p!.clusterName : l.navConnection),
        actions: [
          IconButton(
            key: const Key('connection.refresh'),
            tooltip: l.refresh,
            onPressed: _refreshing ? null : _refresh,
            icon: _refreshing ? const ButtonSpinner() : const Icon(Icons.refresh),
          ),
          if (widget.standalone)
            IconButton(
              tooltip: l.navSettings,
              icon: const Icon(Icons.settings_outlined),
              onPressed: () => Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const SettingsScreen())),
            ),
        ],
      ),
      body: p == null
          ? const SizedBox.shrink()
          : RefreshIndicator(
              onRefresh: _refresh,
              child: ListView(
                padding: const EdgeInsets.all(16),
                children: [
                  Constrained(
                    maxWidth: 560,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        _StatusCard(profile: p),
                        const SizedBox(height: 16),
                        _ConnectCard(
                          vpn: app.vpn,
                          systemVpn: app.systemVpn,
                          notice: app.vpnNotice,
                          active: p.state == 'active',
                          busy: _switching,
                          onToggle: () => _toggle(app),
                        ),
                        const SizedBox(height: 16),
                        _DetailsCard(profile: p),
                      ],
                    ),
                  ),
                ],
              ),
            ),
    );
  }
}

class _StatusCard extends StatelessWidget {
  const _StatusCard({required this.profile});

  final ProfileState profile;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final active = profile.state == 'active';
    final tone = active
        ? Tone.good
        : (profile.state == 'paused' || profile.state == 'over_quota' ? Tone.warn : Tone.bad);
    final (bg, fg) = tone.colors(theme.colorScheme);
    return Card(
      key: const Key('connection.status'),
      color: bg,
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Row(
          children: [
            Icon(active ? Icons.verified_user_outlined : Icons.block, size: 40, color: fg),
            const SizedBox(width: 16),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    active ? l.accessActive : l.accessBlocked,
                    style: theme.textTheme.titleLarge?.copyWith(color: fg),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    active ? l.accessActiveText : reasonText(l, profile.state, profile.reason),
                    style: theme.textTheme.bodyMedium?.copyWith(color: fg),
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

/// The connect button: the system VPN (Android; macOS builds signed for
/// the packet tunnel extension), or the engine's local proxy labelled as
/// the test mode where the build has no usable VPN module.
class _ConnectCard extends StatelessWidget {
  const _ConnectCard({
    required this.vpn,
    required this.systemVpn,
    required this.notice,
    required this.active,
    required this.busy,
    required this.onToggle,
  });

  final VpnState vpn;
  final bool systemVpn;
  final VpnNotice? notice;
  final bool active;
  final bool busy;
  final VoidCallback onToggle;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final on = vpn.state == 'running';
    final transitioning = vpn.state == 'starting' || vpn.state == 'stopping';
    final n = notice;
    final noticeText = n == null || on
        ? null
        : switch (n.code) {
            'access_lost' || 'access_denied' => l.vpnStoppedAccess,
            'vpn_revoked' => l.vpnStoppedRevoked,
            'vpn_failed' => l.vpnStoppedFailed,
            _ => l.vpnStopped,
          };
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Expanded(child: Text(l.connectTitle, style: theme.textTheme.titleMedium)),
                if (!systemVpn) StatusChip(label: l.testMode, tone: Tone.neutral),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              systemVpn ? (on ? l.vpnOnText : l.vpnText) : l.testModeText,
              key: const Key('connection.text'),
              style: theme.textTheme.bodyMedium,
            ),
            const SizedBox(height: 16),
            SizedBox(
              height: 52,
              child: FilledButton.icon(
                key: const Key('connection.toggle'),
                onPressed: busy || transitioning || (!on && !active) ? null : onToggle,
                icon: busy || transitioning
                    ? const ButtonSpinner()
                    : Icon(on ? Icons.stop_circle_outlined : Icons.play_circle_outline),
                label: Text(systemVpn ? (on ? l.vpnDisconnect : l.vpnConnect) : (on ? l.proxyStop : l.proxyStart)),
                style: on
                    ? FilledButton.styleFrom(
                        backgroundColor: theme.colorScheme.secondaryContainer,
                        foregroundColor: theme.colorScheme.onSecondaryContainer,
                      )
                    : null,
              ),
            ),
            if (on && systemVpn && vpn.warning == 'routes_overridden') ...[
              const SizedBox(height: 12),
              Text(
                l.vpnRoutesOverridden,
                key: const Key('connection.warning'),
                style: TextStyle(color: theme.colorScheme.error),
              ),
            ],
            if (on) ...[
              const SizedBox(height: 16),
              if (!systemVpn) ...[
                InfoRow(label: 'SOCKS5', value: proxySocks),
                InfoRow(label: 'HTTP', value: proxyHttp),
              ],
              InfoRow(
                label: l.trafficSinceStart,
                value: '↑ ${formatBytes(l, vpn.stats.uplink)}   ↓ ${formatBytes(l, vpn.stats.downlink)}',
              ),
            ],
            if (vpn.state == 'failed' && vpn.lastError.isNotEmpty) ...[
              const SizedBox(height: 12),
              Text(systemVpn ? l.vpnFailed : l.proxyFailed, style: TextStyle(color: theme.colorScheme.error)),
            ] else if (noticeText != null) ...[
              const SizedBox(height: 12),
              Text(noticeText, key: const Key('connection.notice'), style: TextStyle(color: theme.colorScheme.error)),
            ],
          ],
        ),
      ),
    );
  }
}

class _DetailsCard extends StatelessWidget {
  const _DetailsCard({required this.profile});

  final ProfileState profile;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final p = profile;
    final quota = p.quotaBytes;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              quota > 0
                  ? l.trafficOfQuota(formatBytes(l, p.clientUsed), formatBytes(l, quota))
                  : l.trafficUsed(formatBytes(l, p.clientUsed)),
              style: Theme.of(context).textTheme.titleMedium,
            ),
            Text(
              p.period.isEmpty ? '' : l.trafficPeriod(formatPeriod(l, p.period)),
              style: Theme.of(context).textTheme.bodySmall,
            ),
            if (quota > 0) ...[
              const SizedBox(height: 8),
              LinearProgressIndicator(value: (p.clientUsed / quota).clamp(0, 1).toDouble(), minHeight: 6),
            ],
            const SizedBox(height: 16),
            InfoRow(label: l.labelServers, value: p.servers.isEmpty ? '—' : p.servers.join(', ')),
            InfoRow(label: l.labelPerson, value: p.clientName),
            InfoRow(label: l.labelDevice, value: p.deviceName),
            InfoRow(label: l.labelValidUntil, value: p.expiresAt == null ? l.noExpiry : formatDate(l, p.expiresAt!)),
            if (p.updatedAt != null) InfoRow(label: l.labelUpdated, value: formatDateTime(l, p.updatedAt!)),
          ],
        ),
      ),
    );
  }
}
