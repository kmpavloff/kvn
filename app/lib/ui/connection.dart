import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../platform.dart';
import '../state/app_controller.dart';
import 'common.dart';
import 'format.dart';
import 'messages.dart';
import 'settings.dart';
import 'theme.dart';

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
      body: SafeArea(
        child: p == null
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
    final p = KvnTokens.of(context).palette;
    final active = profile.state == 'active';
    final paused = profile.state == 'paused' || profile.state == 'over_quota';
    final tone = active ? Tone.good : (paused ? Tone.warn : Tone.bad);
    final (bg, fg) = tone.colors(context);
    final title = active ? l.accessActive : l.accessBlocked;
    final text = active ? l.accessActiveText : reasonText(l, profile.state, profile.reason);
    // Access that works is a quiet line; no access is the message of the
    // screen.
    return Card(
      key: const Key('connection.status'),
      color: active ? null : bg,
      child: Padding(
        padding: EdgeInsets.symmetric(horizontal: 20, vertical: active ? 16 : 20),
        child: Row(
          crossAxisAlignment: active ? CrossAxisAlignment.center : CrossAxisAlignment.start,
          children: [
            IconBadge(
              icon: active ? Icons.verified_user_outlined : (paused ? Icons.pause : Icons.block),
              size: active ? 40 : 44,
              background: active ? p.goodSoft : fg.withValues(alpha: 0.12),
              foreground: active ? p.good : fg,
            ),
            const SizedBox(width: 16),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    title,
                    style: (active ? theme.textTheme.titleMedium : theme.textTheme.titleLarge)?.copyWith(
                      color: active ? null : fg,
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(text, style: theme.textTheme.bodyMedium?.copyWith(color: active ? p.muted : fg)),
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
///
/// A state line on top (a coloured dot and words), the round button, and
/// below it what the state means. With the tunnel up the core also tells
/// whether the server answers (`vpn.link`): `checking` is a quiet note on
/// the state line, `down` turns the card to the warning tone; the button
/// still disconnects.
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
    final p = KvnTokens.of(context).palette;
    final on = vpn.state == 'running';
    final transitioning = vpn.state == 'starting' || vpn.state == 'stopping';
    final working = busy || transitioning;
    final noLink = !working && vpn.noLink;
    final checking = !working && on && vpn.link == 'checking';
    final n = notice;
    final noticeText = n == null || on
        ? null
        : switch (n.code) {
            'access_lost' || 'access_denied' => l.vpnStoppedAccess,
            'vpn_revoked' => l.vpnStoppedRevoked,
            'vpn_failed' => l.vpnStoppedFailed,
            _ => l.vpnStopped,
          };
    final stopping = vpn.state == 'stopping' || (busy && on);
    final (stateText, dot, stateColor) = working
        ? (stopping ? l.vpnStateDisconnecting : l.vpnStateConnecting, p.primary, p.muted)
        : noLink
        ? (l.vpnNoLink, p.warn, p.warn)
        : on
        ? (l.vpnStateOn, p.good, p.text)
        : (l.vpnStateOff, p.outline, p.muted);
    final error = TextStyle(color: theme.colorScheme.error);
    return Card(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(20, 18, 20, 24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Container(
                  width: 10,
                  height: 10,
                  decoration: BoxDecoration(color: dot, shape: BoxShape.circle),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Text.rich(
                    TextSpan(
                      text: stateText,
                      children: [
                        // A quiet note: the tunnel is up, the core is
                        // confirming that the server answers.
                        if (checking)
                          TextSpan(
                            text: '   ${l.vpnLinkChecking}',
                            style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
                          ),
                      ],
                    ),
                    key: const Key('connection.state'),
                    style: theme.textTheme.titleMedium?.copyWith(color: stateColor),
                  ),
                ),
                if (!systemVpn) ...[const SizedBox(width: 8), StatusChip(label: l.testMode, tone: Tone.neutral)],
              ],
            ),
            const SizedBox(height: 28),
            _ConnectButton(
              on: on,
              warn: noLink,
              working: working,
              onPressed: working || (!on && !active) ? null : onToggle,
              label: systemVpn ? (on ? l.vpnDisconnect : l.vpnConnect) : (on ? l.proxyStop : l.proxyStart),
            ),
            const SizedBox(height: 24),
            if (noLink)
              _NoLinkPanel(text: l.vpnNoLinkText)
            else
              Text(
                systemVpn ? (on ? l.vpnOnText : l.vpnText) : l.testModeText,
                key: const Key('connection.text'),
                textAlign: TextAlign.center,
                style: theme.textTheme.bodyMedium?.copyWith(color: p.muted),
              ),
            if (on && systemVpn && vpn.warning == 'routes_overridden') ...[
              const SizedBox(height: 12),
              Text(
                l.vpnRoutesOverridden,
                key: const Key('connection.warning'),
                textAlign: TextAlign.center,
                style: error,
              ),
            ],
            if (on) ...[
              const SizedBox(height: 16),
              const Divider(),
              const SizedBox(height: 8),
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
              Text(systemVpn ? l.vpnFailed : l.proxyFailed, textAlign: TextAlign.center, style: error),
            ] else if (noticeText != null) ...[
              const SizedBox(height: 12),
              Text(
                noticeText,
                key: const Key('connection.notice'),
                textAlign: TextAlign.center,
                // No access: the card above already says why, in its colour.
                style: n!.code == 'access_lost' || n.code == 'access_denied'
                    ? theme.textTheme.bodyMedium?.copyWith(color: p.muted)
                    : error,
              ),
            ],
          ],
        ),
      ),
    );
  }
}

/// What "no connection to the server" means, in the warning tone.
class _NoLinkPanel extends StatelessWidget {
  const _NoLinkPanel({required this.text});

  final String text;

  @override
  Widget build(BuildContext context) {
    final (bg, fg) = Tone.warn.colors(context);
    return Container(
      key: const Key('connection.nolink'),
      padding: const EdgeInsets.fromLTRB(14, 12, 14, 12),
      decoration: BoxDecoration(color: bg, borderRadius: BorderRadius.circular(kvnChipRadius)),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.cloud_off_outlined, size: 20, color: fg),
          const SizedBox(width: 12),
          Expanded(
            child: Text(text, style: Theme.of(context).textTheme.bodyMedium?.copyWith(color: fg)),
          ),
        ],
      ),
    );
  }
}

/// The big round button with a soft halo. Off: the accent invites to
/// connect. On: the calm positive colour; in the warning tone while the
/// server does not answer ([warn]).
class _ConnectButton extends StatelessWidget {
  const _ConnectButton({
    required this.on,
    required this.warn,
    required this.working,
    required this.onPressed,
    required this.label,
  });

  final bool on;
  final bool warn;
  final bool working;
  final VoidCallback? onPressed;
  final String label;

  static const _size = 168.0;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final enabled = onPressed != null;
    final (bg, fg, ring) = !on
        ? (p.primary, p.onPrimary, p.primary)
        : warn
        ? (p.warnSoft, p.onWarnSoft, p.warn)
        : (p.goodSoft, p.onGoodSoft, p.good);
    final disabledFg = p.text.withValues(alpha: 0.40);
    final lit = enabled || working;
    return Center(
      child: Container(
        padding: const EdgeInsets.all(12),
        decoration: lit
            ? BoxDecoration(
                shape: BoxShape.circle,
                color: ring.withValues(alpha: on ? 0.14 : 0.10),
              )
            : null,
        child: SizedBox.square(
          dimension: _size,
          child: FilledButton(
            key: const Key('connection.toggle'),
            onPressed: onPressed,
            style: FilledButton.styleFrom(
              shape: const CircleBorder(),
              side: on ? BorderSide(color: ring, width: 1.5) : null,
              padding: const EdgeInsets.all(18),
              minimumSize: const Size.square(_size),
              backgroundColor: bg,
              foregroundColor: fg,
              disabledBackgroundColor: p.text.withValues(alpha: 0.08),
              disabledForegroundColor: disabledFg,
              textStyle: theme.textTheme.labelLarge?.copyWith(fontSize: 16),
            ),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                if (working)
                  SizedBox(
                    width: 28,
                    height: 28,
                    child: CircularProgressIndicator(strokeWidth: 2.5, color: enabled ? fg : disabledFg),
                  )
                else
                  const Icon(Icons.power_settings_new, size: 44),
                const SizedBox(height: 10),
                Text(label, textAlign: TextAlign.center, maxLines: 2, overflow: TextOverflow.ellipsis),
              ],
            ),
          ),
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
              style: Theme.of(context).textTheme.bodySmall
                  ?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant),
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
