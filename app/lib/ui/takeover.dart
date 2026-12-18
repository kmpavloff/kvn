import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../core/kvn_core.dart';
import '../core/models.dart';
import '../state/app_controller.dart';
import 'add_server.dart';
import 'admin_common.dart';
import 'common.dart';
import 'messages.dart';
import 'theme.dart';

enum _Phase { intro, running, done, failed }

/// "Become the main device" on a co-owner whose main device is lost
/// (cluster.takeover, docs/ADMINS.md 5.2): what it does and costs in plain
/// words, then the steps of each server live (the logins with this
/// device's own key first, then each moves to the new key), then the
/// outcome — the new network ID, the servers that moved and those that
/// stayed behind.
class TakeoverScreen extends StatefulWidget {
  const TakeoverScreen({super.key});

  @override
  State<TakeoverScreen> createState() => _TakeoverScreenState();
}

class _TakeoverScreenState extends State<TakeoverScreen> {
  /// The network this screen works on (named in the title): the one
  /// active when it opened; the operation stays on it.
  late final String _network = AppScope.read(context).cluster?.name ?? '';

  _Phase _phase = _Phase.intro;
  Operation? _op;
  StreamSubscription<OperationProgress>? _sub;
  final List<String> _order = [];
  final Map<String, Map<String, StepProgress>> _steps = {};
  Map<String, dynamic>? _result;
  Object? _error;
  bool _cancelling = false;

  @override
  void dispose() {
    _sub?.cancel();
    super.dispose();
  }

  Future<void> _start() async {
    final l = context.l;
    final ok = await confirm(
      context,
      title: l.takeoverConfirmTitle,
      text: l.takeoverConfirmText,
      action: l.takeoverAction,
      destructive: true,
    );
    if (!ok || !mounted) return;
    final app = AppScope.read(context);
    setState(() {
      _phase = _Phase.running;
      _order.clear();
      _steps.clear();
      _result = null;
      _error = null;
      _cancelling = false;
    });
    final op = app.core.start('cluster.takeover', {});
    _op = op;
    _sub = op.progress.listen((p) {
      if (p is! StepProgress) return;
      setState(() {
        if (!_order.contains(p.server)) _order.add(p.server);
        _steps.putIfAbsent(p.server, () => {})[p.step] = p;
      });
    });
    try {
      final r = await op.result;
      await app.reloadCluster();
      if (!mounted) return;
      setState(() {
        _result = r;
        _phase = _Phase.done;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e;
        _phase = _Phase.failed;
      });
    } finally {
      await _sub?.cancel();
      _sub = null;
    }
  }

  Future<void> _cancel() async {
    setState(() => _cancelling = true);
    try {
      await _op?.cancel();
    } catch (e) {
      if (mounted) showError(context, e);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return PopScope(
      canPop: _phase != _Phase.running,
      child: Scaffold(
        appBar: AppBar(title: NetworkTitle(title: l.takeoverTitle, name: _network, switcher: false)),
        body: SafeArea(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: Constrained(
              maxWidth: 600,
              child: switch (_phase) {
                _Phase.intro => _introView(context),
                _ => _progressView(context),
              },
            ),
          ),
        ),
      ),
    );
  }

  Widget _introView(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    return Column(
      key: const Key('takeover.intro'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const IconBadge(icon: Icons.key_outlined, size: 72),
        const SizedBox(height: 16),
        Text(l.takeoverIntroTitle, style: theme.textTheme.titleLarge, textAlign: TextAlign.center),
        const SizedBox(height: 8),
        Text(l.takeoverIntro, style: theme.textTheme.bodyLarge),
        const SizedBox(height: 16),
        NoteCard(icon: Icons.fingerprint, text: l.takeoverNewId),
        const SizedBox(height: 8),
        NoteCard(icon: Icons.devices_outlined, tone: Tone.good, text: l.takeoverFamily),
        const SizedBox(height: 8),
        NoteCard(icon: Icons.phonelink_erase_outlined, tone: Tone.warn, text: l.takeoverOthers),
        const SizedBox(height: 8),
        NoteCard(icon: Icons.bolt, tone: Tone.warn, text: l.takeoverActNow),
        const SizedBox(height: 24),
        FilledButton(key: const Key('takeover.start'), onPressed: _start, child: Text(l.takeoverAction)),
      ],
    );
  }

  Widget _progressView(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final running = _phase == _Phase.running;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (running) ...[
          Text(l.takeoverRunning, style: theme.textTheme.titleLarge),
          const SizedBox(height: 4),
          Text(l.takeoverRunningText),
          const SizedBox(height: 12),
          const LinearProgressIndicator(),
        ] else if (_phase == _Phase.done)
          _outcome(context)
        else ...[
          InlineError(error: _error ?? CoreException('failed', ''), text: _failText(context)),
          const SizedBox(height: 8),
          Text(l.takeoverFailedNothing),
        ],
        const SizedBox(height: 16),
        for (final s in _order)
          Card(
            key: Key('takeover.server.$s'),
            margin: const EdgeInsets.only(bottom: 12),
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 8),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  ListTile(title: Text(s.isEmpty ? '—' : s, style: theme.textTheme.titleMedium)),
                  Divider(height: 1, indent: 16, endIndent: 16, color: p.hairline),
                  for (final id in [
                    ...recoverSteps,
                    for (final k in (_steps[s] ?? const <String, StepProgress>{}).keys)
                      if (!recoverSteps.contains(k)) k,
                  ])
                    if (_steps[s]?[id] != null || running)
                      StepTile(keyPrefix: '$s/', id: id, step: _steps[s]?[id], active: running),
                ],
              ),
            ),
          ),
        const SizedBox(height: 16),
        if (running)
          OutlinedButton(
            key: const Key('takeover.cancel'),
            onPressed: _cancelling ? null : _cancel,
            child: Text(_cancelling ? l.cancelling : l.cancel),
          )
        else if (_phase == _Phase.done)
          FilledButton(
            key: const Key('takeover.done'),
            onPressed: () => Navigator.of(context).popUntil((r) => r.isFirst),
            child: Text(l.done),
          )
        else
          FilledButton(key: const Key('takeover.retry'), onPressed: _start, child: Text(l.retry)),
      ],
    );
  }

  String? _failText(BuildContext context) {
    final l = context.l;
    return switch (_error) {
      CoreException(code: ErrorCode.sshAuthFailed) => l.takeoverErrSshAuth,
      CoreException(code: ErrorCode.noServers) => l.takeoverErrNoServers,
      _ => null,
    };
  }

  Widget _outcome(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final r = _result ?? const {};
    final moved = [
      for (final s in (r['servers'] as List?) ?? const [])
        if (s is Map) '${s['name'] ?? ''}',
    ];
    final failed = [
      for (final s in (r['failed'] as List?) ?? const [])
        if (s is Map) (name: '${s['name'] ?? ''}', code: '${s['code'] ?? ''}', error: '${s['error'] ?? ''}'),
    ];
    final others = [for (final o in (r['others'] as List?) ?? const []) '$o'];
    final notMoved = {...failed.map((f) => f.name), ...others}.toList();
    final id = '${r['cluster_id'] ?? AppScope.of(context).cluster?.id ?? ''}';
    return Column(
      key: const Key('takeover.outcome'),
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
                      child: Text(l.takeoverDone, style: theme.textTheme.titleLarge?.copyWith(color: p.onGoodSoft)),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                if (moved.isNotEmpty)
                  Text(l.takeoverMoved(moved.join(', ')), style: TextStyle(color: p.onGoodSoft)),
                Text(l.joinNetworkId(groupHex(id)), style: TextStyle(color: p.onGoodSoft)),
              ],
            ),
          ),
        ),
        if (notMoved.isNotEmpty) ...[
          const SizedBox(height: 12),
          NoteCard(
            key: const Key('takeover.notMoved'),
            icon: Icons.dns_outlined,
            tone: Tone.warn,
            text: l.takeoverNotMoved(notMoved.join(', ')),
          ),
          for (final f in failed)
            Padding(
              padding: const EdgeInsets.only(top: 4, left: 16),
              child: Text(
                '${f.name}: ${f.code.isEmpty ? f.error : errorText(l, CoreException(f.code, f.error))}',
                style: theme.textTheme.bodySmall,
              ),
            ),
        ],
        const SizedBox(height: 12),
        NoteCard(icon: Icons.devices_outlined, text: l.takeoverNextFamily),
        const SizedBox(height: 8),
        NoteCard(icon: Icons.add_moderator_outlined, text: l.takeoverNextAdmins),
      ],
    );
  }
}
