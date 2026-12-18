import 'package:material_ui/material_ui.dart';

import '../core/kvn_core.dart';
import '../core/models.dart';
import '../state/app_controller.dart';
import 'accept_invite.dart';
import 'admin_common.dart';
import 'common.dart';
import 'format.dart';
import 'messages.dart';
import 'new_device.dart';
import 'theme.dart';

enum _JoinPhase { input, info, waiting }

/// A new admin device (docs/ADMINS.md, 3.3 and 8): the main device's
/// invitation `kvn://a/` (camera, paste, file or a link opened by the
/// system); then which network it is — its name AND its ID, since a planted
/// invitation of someone else's network is the threat (12.3) — and this
/// device's name; then this device's answer `kvn://r/` as a QR with its
/// fingerprint, and the wait for the main device (admin.join_wait, run by
/// [AppController] so the screen may close; it goes on after a restart);
/// then the network this device now manages, again with its ID.
class AdminJoinScreen extends StatefulWidget {
  const AdminJoinScreen({super.key, this.initialLink, this.another = false});

  final String? initialLink;

  /// Join another network (issue #17): start with the invitation even if
  /// the active network's join is waiting (it goes on in the background).
  final bool another;

  @override
  State<AdminJoinScreen> createState() => _AdminJoinScreenState();
}

class _AdminJoinScreenState extends State<AdminJoinScreen> {
  final _text = TextEditingController();
  final _name = TextEditingController();
  late _JoinPhase _phase;
  String? _link;
  AdminLinkInfo? _info;
  bool _ssh = true;
  Object? _error;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    final app = AppScope.read(context);
    final waiting = app.cluster?.join != null || app.joined != null;
    _phase = waiting && widget.initialLink == null && !widget.another ? _JoinPhase.waiting : _JoinPhase.input;
    if (_phase == _JoinPhase.input && widget.initialLink != null) {
      _text.text = widget.initialLink!;
      WidgetsBinding.instance.addPostFrameCallback((_) => _inspect(widget.initialLink!));
    }
  }

  @override
  void dispose() {
    _text.dispose();
    _name.dispose();
    super.dispose();
  }

  Future<void> _inspect(String link) async {
    if (!isAdminInvite(link)) {
      setState(() => _error = CoreException('pairing_invalid', ''));
      return;
    }
    final app = AppScope.read(context);
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final info = AdminLinkInfo.fromJson(await app.core.call('admin.inspect_link', {'link': link}));
      if (!mounted) return;
      setState(() {
        _link = link;
        _info = info;
        _ssh = info.ssh;
        _name.text = info.name.isNotEmpty ? info.name : (app.info?.device ?? '');
        _phase = _JoinPhase.info;
      });
    } catch (e) {
      if (mounted) setState(() => _error = e);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _join() async {
    final l = context.l;
    final app = AppScope.read(context);
    final info = _info!;
    if (_name.text.trim().isEmpty) {
      showMessage(context, l.joinNameRequired);
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      // The joined network is added next to the ones this device manages
      // (an unfinished setup stays in the list too).
      Future<void> join() => app.core.call('admin.join', {
        'link': _link,
        'name': _name.text.trim(),
        if (info.ssh && !_ssh) 'ssh': false,
      });
      try {
        await join();
      } on CoreException catch (e) {
        // A join of the same network waits (another invitation): replace
        // it, if the person agrees. Another `busy` (a server being set
        // up) is said as it is.
        final waiting = app.networks
            .where((n) => n.state == 'joining' && n.clusterId == info.clusterId)
            .firstOrNull;
        final legacy = !app.networksSupported && app.cluster?.join != null;
        if (e.code != ErrorCode.busy || !mounted || (waiting == null && !legacy)) rethrow;
        final other = waiting?.join?.clusterName ?? app.cluster?.join?.clusterName ?? '';
        final ok = await confirm(
          context,
          title: l.joinReplaceTitle,
          text: l.joinReplaceText(other),
          action: l.joinReplaceAction,
          destructive: true,
        );
        if (!ok) return;
        await app.cancelJoin(waiting?.id);
        await join();
      }
      await app.reloadCluster();
      app.startJoinWait();
      if (mounted) setState(() => _phase = _JoinPhase.waiting);
    } catch (e) {
      if (mounted) setState(() => _error = e);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _cancel() async {
    final l = context.l;
    final ok = await confirm(
      context,
      title: l.joinCancelTitle,
      text: l.joinCancelText,
      action: l.joinCancelAction,
      destructive: true,
    );
    if (!ok || !mounted) return;
    final app = AppScope.read(context);
    final r = await runBusy(context, () async {
      await app.cancelJoin();
      return true;
    });
    if (r == true && mounted) Navigator.of(context).popUntil((route) => route.isFirst);
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final app = AppScope.of(context);
    return Scaffold(
      appBar: AppBar(title: Text(l.joinTitle)),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Constrained(
            maxWidth: 560,
            child: switch (_phase) {
              _JoinPhase.input => _inputView(context),
              _JoinPhase.info => _infoView(context, _info!),
              _JoinPhase.waiting => _waitView(context, app),
            },
          ),
        ),
      ),
    );
  }

  Widget _inputView(BuildContext context) {
    final l = context.l;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(l.joinIntro, style: Theme.of(context).textTheme.bodyLarge),
        const SizedBox(height: 24),
        LinkInput(
          fieldKey: const Key('join.link'),
          controller: _text,
          label: l.joinLinkLabel,
          hint: 'kvn://a/…',
          scanPrompt: l.joinScanPrompt,
          pasteEmpty: l.joinClipboardEmpty,
          onLink: _inspect,
          busy: _busy,
        ),
        if (_error != null) ...[
          const SizedBox(height: 16),
          InlineError(
            error: _error!,
            text: _error is CoreException && (_error as CoreException).code == ErrorCode.pairingInvalid
                ? l.joinNotInvite
                : null,
          ),
        ],
        const SizedBox(height: 24),
        FilledButton(
          key: const Key('join.continue'),
          onPressed: _busy
              ? null
              : () {
                  final link = extractInviteLink(_text.text);
                  if (link == null) {
                    setState(() => _error = CoreException('pairing_invalid', ''));
                  } else {
                    _inspect(link);
                  }
                },
          child: _busy ? const ButtonSpinner() : Text(l.continueAction),
        ),
      ],
    );
  }

  Widget _infoView(BuildContext context, AdminLinkInfo info) {
    final l = context.l;
    final theme = Theme.of(context);
    final app = AppScope.of(context);
    // A network this device manages already (not an unfinished setup,
    // which the join drops after a question).
    final managed = app.adminReady ? app.cluster : null;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const IconBadge(icon: Icons.admin_panel_settings_outlined, size: 72),
        const SizedBox(height: 16),
        Text(
          l.joinNetwork(info.clusterName),
          key: const Key('join.network'),
          style: theme.textTheme.titleLarge,
          textAlign: TextAlign.center,
        ),
        const SizedBox(height: 16),
        FingerprintBox(fingerprint: groupHex(info.clusterId), label: l.networkId),
        const SizedBox(height: 8),
        Text(l.joinCheckNetwork, style: theme.textTheme.bodyMedium, textAlign: TextAlign.center),
        const SizedBox(height: 16),
        Text(info.ssh && _ssh ? l.joinWillCoOwner : l.joinWillHelper, style: theme.textTheme.bodyLarge),
        if (info.ssh)
          SwitchListTile(
            key: const Key('join.ssh'),
            contentPadding: EdgeInsets.zero,
            value: _ssh,
            onChanged: _busy ? null : (v) => setState(() => _ssh = v),
            title: Text(l.joinSshSwitch),
            subtitle: Text(l.joinSshSwitchText),
          ),
        if (info.expiresAt != null)
          InfoRow(
            label: info.expired ? l.inviteExpiredAt : l.inviteValidUntil,
            value: formatDateTime(l, info.expiresAt!),
          ),
        const SizedBox(height: 16),
        TextField(
          key: const Key('join.name'),
          controller: _name,
          maxLength: 32,
          enabled: !_busy,
          textCapitalization: TextCapitalization.sentences,
          decoration: InputDecoration(labelText: l.joinNameLabel, helperText: l.joinNameHelp),
        ),
        if (info.expired) ...[const SizedBox(height: 16), InlineError(error: CoreException('pairing_expired', ''))],
        if (managed != null) ...[
          const SizedBox(height: 16),
          NoteCard(
            key: const Key('join.alreadyAdmin'),
            icon: Icons.admin_panel_settings_outlined,
            tone: Tone.warn,
            text: managed.id == info.clusterId ? l.joinAlreadyThis : l.joinAlreadyOther(managed.name),
          ),
        ],
        if (_error != null) ...[const SizedBox(height: 16), InlineError(error: _error!)],
        const SizedBox(height: 24),
        FilledButton(
          key: const Key('join.start'),
          onPressed: _busy || info.expired || managed != null ? null : _join,
          child: _busy ? const ButtonSpinner() : Text(l.joinStart),
        ),
        const SizedBox(height: 8),
        TextButton(
          onPressed: _busy
              ? null
              : () => setState(() {
                  _phase = _JoinPhase.input;
                  _info = null;
                  _error = null;
                }),
          child: Text(l.inviteOtherLink),
        ),
      ],
    );
  }

  Widget _waitView(BuildContext context, AppController app) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final done = app.joined;
    if (done != null) {
      return Column(
        key: const Key('join.done'),
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Card(
            color: p.goodSoft,
            child: Padding(
              padding: const EdgeInsets.all(20),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Icon(Icons.check_circle, color: p.good, size: 32),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Text(
                          l.joinDone(done.name),
                          style: theme.textTheme.titleLarge?.copyWith(color: p.onGoodSoft),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Text(l.joinDoneId(groupHex(done.id)), style: TextStyle(color: p.onGoodSoft)),
                  const SizedBox(height: 4),
                  Text(
                    roleName(l, done.root ? AdminRole.main : (done.ssh ? AdminRole.coOwner : AdminRole.helper)),
                    style: TextStyle(color: p.onGoodSoft),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 24),
          FilledButton(
            key: const Key('join.close'),
            onPressed: () {
              app.joined = null;
              Navigator.of(context).popUntil((r) => r.isFirst);
            },
            child: Text(l.done),
          ),
        ],
      );
    }
    final j = app.cluster?.join;
    if (j == null) {
      // Cancelled elsewhere, or the wait failed and dropped the state.
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (app.joinError != null) InlineError(error: app.joinError!, text: _joinErrorText(context, app.joinError!)),
          const SizedBox(height: 16),
          OutlinedButton(
            onPressed: () => Navigator.of(context).popUntil((r) => r.isFirst),
            child: Text(l.close),
          ),
        ],
      );
    }
    final err = app.joinError;
    final state = app.joinState;
    final (String line, IconData icon, Color color) = switch (state) {
      'unreachable' => (l.joinStateUnreachable, Icons.cloud_off_outlined, p.warn),
      'granted' || 'syncing' => (l.joinStateGranted, Icons.sync, p.good),
      _ => (l.joinStateWaiting, Icons.hourglass_top, p.primary),
    };
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          l.joinNetwork(j.clusterName),
          style: theme.textTheme.titleMedium,
          textAlign: TextAlign.center,
        ),
        Text(
          l.joinNetworkId(groupHex(j.clusterId)),
          style: theme.textTheme.bodySmall?.copyWith(fontFamily: 'monospace', color: p.muted),
          textAlign: TextAlign.center,
        ),
        const SizedBox(height: 16),
        Text(l.joinShowText, style: theme.textTheme.bodyLarge, textAlign: TextAlign.center),
        const SizedBox(height: 16),
        QrBox(key: const Key('join.qr'), data: j.request),
        const SizedBox(height: 16),
        FingerprintBox(fingerprint: j.fingerprint),
        const SizedBox(height: 8),
        Text(l.joinFingerprintText, style: theme.textTheme.bodySmall, textAlign: TextAlign.center),
        const SizedBox(height: 16),
        LinkActions(link: j.request, shareText: l.joinShareText(j.request), keyPrefix: 'join'),
        const SizedBox(height: 24),
        if (err != null) ...[
          InlineError(error: err, text: _joinErrorText(context, err)),
          const SizedBox(height: 12),
          FilledButton(
            key: const Key('join.retry'),
            onPressed: app.startJoinWait,
            child: Text(l.retry),
          ),
        ] else
          Card(
            key: Key('join.state.${state.isEmpty ? 'waiting' : state}'),
            child: ListTile(
              // A long wait is a quiet icon; the short last part spins.
              leading: state == 'granted' || state == 'syncing'
                  ? SizedBox(
                      width: 24,
                      height: 24,
                      child: CircularProgressIndicator(strokeWidth: 2, color: color),
                    )
                  : Icon(icon, color: color),
              title: Text(line),
              subtitle: Text(
                j.expiresAt == null
                    ? l.joinCanClose
                    : '${l.joinCanClose} ${l.pairValidUntil(formatDateTime(l, j.expiresAt!))}',
              ),
            ),
          ),
        const SizedBox(height: 16),
        TextButton(
          key: const Key('join.cancel'),
          style: TextButton.styleFrom(foregroundColor: theme.colorScheme.error),
          onPressed: _cancel,
          child: Text(l.joinCancelAction),
        ),
      ],
    );
  }
}

/// The wait's errors in this flow's words.
String _joinErrorText(BuildContext context, CoreException e) {
  final l = context.l;
  return switch (e.code) {
    ErrorCode.serverUnreachable => l.joinErrUnreachable,
    ErrorCode.pairingExpired => l.joinErrExpired,
    _ => errorText(l, e),
  };
}

/// A pending join (cluster.state `join`) on the start or connection
/// screen: tapping it opens the wait.
class JoinPendingCard extends StatelessWidget {
  const JoinPendingCard({super.key});

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final app = AppScope.of(context);
    final j = app.cluster?.join;
    if (!app.joinPending || j == null) return const SizedBox.shrink();
    final p = KvnTokens.of(context).palette;
    return Card(
      key: const Key('join.pending'),
      color: p.accentSoft,
      child: ListTile(
        iconColor: p.onAccentSoft,
        textColor: p.onAccentSoft,
        leading: const Icon(Icons.hourglass_top),
        title: Text(l.joinPendingTitle(j.clusterName)),
        subtitle: Text(app.joinError != null ? errorText(l, app.joinError!) : l.joinPendingText),
        trailing: const Icon(Icons.chevron_right),
        onTap: () => Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const AdminJoinScreen())),
      ),
    );
  }
}
