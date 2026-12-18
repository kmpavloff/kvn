import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../core/kvn_core.dart';
import '../state/app_controller.dart';
import 'add_server.dart';
import 'admin_common.dart';
import 'common.dart';
import 'messages.dart';
import 'theme.dart';

enum _Phase { running, done, failed }

enum _ServerState { waiting, running, done, failed }

/// The agent upgrade of one or all servers (server.upgrade, docs/M3.md
/// 7.5): the core goes server by server; each server's steps come with its
/// name and are shown in its own section, in the order of [servers]
/// (servers the events name that are not in it are added at the end).
/// It starts when the screen opens.
class ServerUpgradeScreen extends StatefulWidget {
  const ServerUpgradeScreen({super.key, required this.servers, this.all = false});

  /// The servers, in the order the core upgrades them (the home's order,
  /// by name).
  final List<String> servers;

  /// Upgrade every server ({"all": true}) rather than [servers] by name.
  final bool all;

  @override
  State<ServerUpgradeScreen> createState() => _ServerUpgradeScreenState();
}

class _ServerUpgradeScreenState extends State<ServerUpgradeScreen> {
  /// The network this screen works on (named in the title): the one
  /// active when it opened; the operation stays on it.
  late final String _network = AppScope.read(context).cluster?.name ?? '';

  _Phase _phase = _Phase.running;
  Operation? _op;
  StreamSubscription<OperationProgress>? _sub;
  late final List<String> _order = [...widget.servers];
  final Map<String, Map<String, StepProgress>> _steps = {};
  final Map<String, List<String>> _extra = {};
  Map<String, dynamic>? _result;
  Object? _error;
  bool _cancelling = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _start());
  }

  @override
  void dispose() {
    _sub?.cancel();
    super.dispose();
  }

  Future<void> _start() async {
    final app = AppScope.read(context);
    try {
      await app.prepareAdminAssets();
    } catch (e) {
      if (mounted) {
        setState(() {
          _phase = _Phase.failed;
          _error = e;
        });
      }
      return;
    }
    final op = app.core.start('server.upgrade', widget.all ? {'all': true} : {'names': widget.servers});
    _op = op;
    _sub = op.progress.listen(_onProgress);
    try {
      final r = await op.result;
      if (!mounted) return;
      setState(() {
        _phase = _Phase.done;
        _result = r;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _phase = _Phase.failed;
        _error = e;
      });
    } finally {
      await _sub?.cancel();
      _sub = null;
    }
  }

  void _onProgress(OperationProgress p) {
    if (p is! StepProgress) return;
    setState(() {
      final server = p.server;
      if (!_order.contains(server)) _order.add(server);
      final steps = _steps.putIfAbsent(server, () => {});
      final extra = _extra.putIfAbsent(server, () => []);
      if (!serverUpgradeSteps.contains(p.step) && !extra.contains(p.step)) extra.add(p.step);
      final prev = steps[p.step];
      steps[p.step] = p.status == 'progress' && prev != null
          ? StepProgress(
              step: p.step,
              title: p.title,
              status: prev.status,
              message: p.message,
              messageId: p.messageId,
              messageArgs: p.messageArgs,
              server: server,
            )
          : p;
    });
  }

  _ServerState _state(String server) {
    final upgraded = (_result?['upgraded'] as List?)?.contains(server) ?? false;
    if (upgraded) return _ServerState.done;
    final steps = _steps[server];
    if (steps == null || steps.isEmpty) return _ServerState.waiting;
    if (steps.values.any((s) => s.status == 'failed')) return _ServerState.failed;
    final peers = steps['peers']?.status;
    if (peers == 'done' || peers == 'skipped') return _ServerState.done;
    if (_phase == _Phase.failed) return _ServerState.failed;
    return _ServerState.running;
  }

  Future<void> _cancel() async {
    if (_op == null) return;
    setState(() => _cancelling = true);
    try {
      await _op!.cancel();
    } catch (e) {
      if (mounted) showError(context, e);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return PopScope(
      canPop: _phase != _Phase.running,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop && _phase == _Phase.running && !_cancelling) _cancel();
      },
      child: Scaffold(
        appBar: AppBar(
          title: NetworkTitle(title: l.upgradeTitle, name: _network, switcher: false),
        ),
        bottomNavigationBar: SafeArea(
          child: Padding(
            padding: const EdgeInsets.fromLTRB(24, 8, 24, 16),
            child: Center(
              heightFactor: 1,
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 600),
                child: SizedBox(
                  width: double.infinity,
                  child: switch (_phase) {
                    _Phase.running => OutlinedButton(
                      key: const Key('upgrade.cancel'),
                      onPressed: _cancelling || _op == null ? null : _cancel,
                      child: Text(_cancelling ? l.cancelling : l.cancel),
                    ),
                    _Phase.done => FilledButton(
                      key: const Key('upgrade.done'),
                      onPressed: () => Navigator.pop(context),
                      child: Text(l.done),
                    ),
                    _Phase.failed => OutlinedButton(
                      key: const Key('upgrade.close'),
                      onPressed: () => Navigator.pop(context),
                      child: Text(l.close),
                    ),
                  },
                ),
              ),
            ),
          ),
        ),
        body: SafeArea(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: Constrained(
              maxWidth: 600,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  _outcome(context),
                  const SizedBox(height: 16),
                  for (final s in _order) _serverCard(context, s),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _outcome(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final done = [
      for (final s in _order)
        if (_state(s) == _ServerState.done) s,
    ];
    switch (_phase) {
      case _Phase.running:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(l.upgradeRunning, style: theme.textTheme.titleLarge),
            const SizedBox(height: 4),
            Text(l.upgradeRunningText),
          ],
        );
      case _Phase.done:
        return Card(
          key: const Key('upgrade.outcome.done'),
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
                      child: Text(l.upgradeDone, style: theme.textTheme.titleLarge?.copyWith(color: p.onGoodSoft)),
                    ),
                  ],
                ),
                if (done.isNotEmpty) ...[
                  const SizedBox(height: 8),
                  Text(l.upgradeDoneList(done.join(', ')), style: TextStyle(color: p.onGoodSoft)),
                ],
              ],
            ),
          ),
        );
      case _Phase.failed:
        final stopped = [
          for (final s in _order)
            if (_state(s) == _ServerState.failed) s,
        ];
        final notStarted = [
          for (final s in _order)
            if (_state(s) == _ServerState.waiting) s,
        ];
        return Column(
          key: const Key('upgrade.outcome.failed'),
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (stopped.isNotEmpty) ...[
              Text(l.upgradeStopped(stopped.first), style: theme.textTheme.titleLarge),
              const SizedBox(height: 4),
              Text(l.upgradeStoppedText),
              const SizedBox(height: 12),
            ],
            InlineError(error: _error ?? CoreException('failed', '')),
            if (done.isNotEmpty || notStarted.isNotEmpty) const SizedBox(height: 12),
            if (done.isNotEmpty) Text(l.upgradeDoneList(done.join(', '))),
            if (notStarted.isNotEmpty) Text(l.upgradeNotStarted(notStarted.join(', '))),
          ],
        );
    }
  }

  Widget _serverCard(BuildContext context, String server) {
    final l = context.l;
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final p = KvnTokens.of(context).palette;
    final st = _state(server);
    final steps = _steps[server] ?? const {};
    final order = [...serverUpgradeSteps, ...?_extra[server]];
    final Widget icon = switch (st) {
      _ServerState.waiting => Icon(Icons.circle_outlined, color: scheme.outlineVariant),
      _ServerState.running => SizedBox(
        width: 20,
        height: 20,
        child: CircularProgressIndicator(strokeWidth: 2, color: p.primary),
      ),
      _ServerState.done => Icon(Icons.check_circle, color: p.good),
      _ServerState.failed => Icon(Icons.cancel, color: scheme.error),
    };
    final label = switch (st) {
      _ServerState.waiting => l.upgradeServerWaiting,
      _ServerState.running => l.upgradeServerRunning,
      _ServerState.done => l.upgradeServerDone,
      _ServerState.failed => l.upgradeServerFailed,
    };
    // The steps of the server being upgraded or where it stopped; a
    // finished or waiting one is a single line.
    final open = st == _ServerState.running || st == _ServerState.failed;
    return Card(
      key: Key('upgrade.server.$server'),
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 8),
        child: Column(
          children: [
            ListTile(
              leading: SizedBox(width: 24, child: Center(child: icon)),
              title: Text(server.isEmpty ? '—' : server, style: theme.textTheme.titleMedium),
              trailing: Text(
                label,
                key: Key('upgrade.state.$server.${st.name}'),
                style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
              ),
            ),
            if (open) ...[
              Divider(height: 1, indent: 16, endIndent: 16, color: p.hairline),
              for (final id in order)
                if (steps[id] != null || (_phase == _Phase.running && st == _ServerState.running))
                  StepTile(keyPrefix: '$server/', id: id, step: steps[id], active: _phase == _Phase.running),
            ],
          ],
        ),
      ),
    );
  }
}
