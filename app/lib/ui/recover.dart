import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../core/kvn_core.dart';
import '../core/models.dart';
import '../state/app_controller.dart';
import 'add_server.dart';
import 'common.dart';
import 'messages.dart';
import 'ssh_login.dart';
import 'theme.dart';

enum _Phase { intro, form, running, done, failed }

enum _ServerState { waiting, loggingIn, loggedIn, moving, moved, already, unchanged, failed }

final _fingerprint = RegExp(r'SHA256:[A-Za-z0-9+/=]+');

/// Restoring control of a network whose admin device is lost
/// (cluster.recover, docs/M3.md 7.6 and 7.8): what it does and costs in
/// plain words, then one or several servers (the add-server login
/// fields), then the steps of each server live (the logins of all first,
/// then each moves to the new key), then what to do next. In an app that
/// restored a network earlier ([ClusterState.recovery]) it moves the
/// servers of the old network that were not moved then.
///
/// The passwords, keys and passphrases stay in the form, in memory only,
/// while the screen is open, so that a failed run is repeated without
/// typing them again (several servers, each its own login); they go to
/// the core in the request, are cleared after a successful run and dropped
/// with the screen. Nothing stores them.
///
/// [add]: restore another network next to the ones this device manages
/// (issue #17), even if the active one could take more servers of its own
/// earlier recovery. Without it the core still adds a network next to a
/// ready one; it continues the active network's recovery only where there
/// is one to continue.
class RecoverScreen extends StatefulWidget {
  const RecoverScreen({super.key, this.add = false});

  final bool add;

  @override
  State<RecoverScreen> createState() => _RecoverScreenState();
}

class _RecoverScreenState extends State<RecoverScreen> {
  final _form = GlobalKey<FormState>();
  final List<SshLogin> _logins = [SshLogin()];
  late final RecoveryState? _continuing;
  late _Phase _phase;
  String? _formError;

  Operation? _op;
  StreamSubscription<OperationProgress>? _sub;
  List<String> _order = [];
  final Map<String, Map<String, StepProgress>> _steps = {};
  final Map<String, String> _hostKeys = {};
  String _current = '';
  Map<String, dynamic>? _result;
  Object? _error;
  bool _cancelling = false;
  final _scroll = ScrollController();

  @override
  void initState() {
    super.initState();
    final c = AppScope.read(context).cluster;
    _continuing = c != null && c.initialized && !widget.add ? c.recovery : null;
    _phase = _continuing != null ? _Phase.form : _Phase.intro;
  }

  @override
  void dispose() {
    _sub?.cancel();
    _scroll.dispose();
    for (final l in _logins) {
      l.dispose();
    }
    super.dispose();
  }

  void _toTop() {
    if (_scroll.hasClients) _scroll.jumpTo(0);
  }

  String? _duplicate() {
    final seen = <String>{};
    for (final x in _logins) {
      final id = '${x.hostText.toLowerCase()}:${int.tryParse(x.port.text.trim()) ?? 22}';
      if (x.hostText.isNotEmpty && !seen.add(id)) return context.l.recoverDuplicate;
    }
    return null;
  }

  Future<void> _start({bool validate = true}) async {
    if (validate) {
      final dup = _duplicate();
      final ok = _form.currentState!.validate();
      setState(() => _formError = dup);
      if (!ok || dup != null) return;
    }
    final app = AppScope.read(context);
    final l = context.l;
    // A ready active network stays: the recovery makes a new one next to
    // it (after a failed run the unfinished recovery is the active one,
    // and a new run continues it).
    final add = widget.add && app.isAdmin;
    final hosts = [for (final x in _logins) x.request()];
    setState(() {
      for (final x in _logins) {
        x.passphraseError = null;
      }
      _phase = _Phase.running;
      _order = [for (final x in _logins) x.hostText];
      _steps.clear();
      _hostKeys.clear();
      _current = '';
      _result = null;
      _error = null;
      _cancelling = false;
    });
    _toTop();
    final op = app.core.start('cluster.recover', {'hosts': hosts, if (add) 'add': true});
    _op = op;
    _sub = op.progress.listen(_onProgress);
    try {
      final r = await op.result;
      await app.reloadCluster();
      for (final x in _logins) {
        x.clearSecrets();
      }
      if (!mounted) return;
      setState(() {
        _phase = _Phase.done;
        _result = r;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        if (e is CoreException &&
            (e.code == ErrorCode.identityPassphraseNeeded || e.code == ErrorCode.identityPassphraseWrong)) {
          // Refused before anything reached a server: back to the form,
          // the passphrase asked for the server the core names (or every
          // server with a key, if it names none of them).
          final named = [
            for (final x in _logins)
              if (x.useKey && e.message.contains(x.hostText)) x,
          ];
          for (final x in named.isNotEmpty ? named : _logins.where((x) => x.useKey)) {
            x.askPassphrase = true;
            x.passphrase.clear();
            x.passphraseError = errorText(l, e);
          }
          _phase = _Phase.form;
        } else {
          _phase = _Phase.failed;
          _error = e;
        }
      });
    } finally {
      if (mounted) _toTop();
      await _sub?.cancel();
      _sub = null;
    }
  }

  void _onProgress(OperationProgress p) {
    setState(() {
      switch (p) {
        case StepProgress():
          final server = p.server;
          _current = server;
          if (!_order.contains(server)) _order.add(server);
          final steps = _steps.putIfAbsent(server, () => {});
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
        case LogProgress():
          // The host key is trusted during the login of the server whose
          // steps came last.
          final fp = p.text.contains('trusting host key') ? _fingerprint.firstMatch(p.text)?.group(0) : null;
          if (fp != null && _current.isNotEmpty) _hostKeys[_current] = fp;
        case DownloadProgress() || JoinProgress():
          break;
      }
    });
  }

  bool _loggedIn(Map<String, StepProgress> steps) {
    final s = steps['ssh-key']?.status;
    return s == 'done' || s == 'skipped' || steps.containsKey('reroot');
  }

  _ServerState _state(String server) {
    final steps = _steps[server] ?? const {};
    final reroot = steps['reroot']?.status;
    if (reroot == 'done') return _ServerState.moved;
    if (reroot == 'skipped') return _ServerState.already;
    if (steps.values.any((s) => s.status == 'failed')) return _ServerState.failed;
    if (_phase == _Phase.done) {
      for (final s in (_result?['servers'] as List?) ?? const []) {
        if (s is Map && (s['host'] == server || s['name'] == server)) {
          return s['already'] == true ? _ServerState.already : _ServerState.moved;
        }
      }
    }
    if (_phase == _Phase.failed) {
      return steps.values.any((s) => s.status == 'running') ? _ServerState.failed : _ServerState.unchanged;
    }
    if (steps.isEmpty) return _ServerState.waiting;
    if (!_loggedIn(steps)) return _ServerState.loggingIn;
    // The servers move one by one once every login is done; the core
    // reports only the end of each move.
    final allIn = _order.every((s) => _loggedIn(_steps[s] ?? const {}));
    if (allIn) {
      final next = _order.firstWhere((s) {
        final r = _steps[s]?['reroot']?.status;
        return r != 'done' && r != 'skipped';
      }, orElse: () => '');
      if (next == server) return _ServerState.moving;
    }
    return _ServerState.loggedIn;
  }

  Future<void> _cancel() async {
    final l = context.l;
    final ok = await confirm(
      context,
      title: l.recoverStopTitle,
      text: l.recoverStopText,
      action: l.recoverStop,
      destructive: true,
    );
    if (!ok || _op == null) return;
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
        appBar: AppBar(title: Text(l.recoverTitle)),
        bottomNavigationBar: _actions(context),
        body: SafeArea(
          child: SingleChildScrollView(
            controller: _scroll,
            padding: const EdgeInsets.all(24),
            child: Constrained(
              maxWidth: 600,
              child: switch (_phase) {
                _Phase.intro => _introView(context),
                _Phase.form => _formView(context),
                _ => _progressView(context),
              },
            ),
          ),
        ),
      ),
    );
  }

  Widget? _actions(BuildContext context) {
    final l = context.l;
    final Widget? bar = switch (_phase) {
      _Phase.intro => FilledButton(
        key: const Key('recover.continue'),
        onPressed: () {
          setState(() => _phase = _Phase.form);
          _toTop();
        },
        child: Text(l.continueAction),
      ),
      _Phase.form => null,
      _Phase.running => OutlinedButton(
        key: const Key('recover.cancel'),
        onPressed: _cancelling || _op == null ? null : _cancel,
        child: Text(_cancelling ? l.cancelling : l.cancel),
      ),
      _Phase.done => FilledButton(
        key: const Key('recover.done'),
        onPressed: () => Navigator.pop(context),
        child: Text(l.done),
      ),
      _Phase.failed => Row(
        children: [
          Expanded(
            child: OutlinedButton(
              key: const Key('recover.edit'),
              onPressed: () {
                setState(() => _phase = _Phase.form);
                _toTop();
              },
              child: Text(l.recoverEdit),
            ),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: FilledButton(
              key: const Key('recover.retry'),
              onPressed: () => _start(validate: false),
              child: Text(l.retry),
            ),
          ),
        ],
      ),
    };
    if (bar == null) return null;
    return SafeArea(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(24, 8, 24, 16),
        child: Center(
          heightFactor: 1,
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 600),
            child: SizedBox(width: double.infinity, child: bar),
          ),
        ),
      ),
    );
  }

  Widget _introView(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    return Column(
      key: const Key('recover.intro'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const IconBadge(icon: Icons.key_outlined, size: 72),
        const SizedBox(height: 16),
        Text(l.recoverIntroTitle, style: theme.textTheme.titleLarge, textAlign: TextAlign.center),
        const SizedBox(height: 8),
        Text(l.recoverIntro, style: theme.textTheme.bodyLarge),
        const SizedBox(height: 16),
        _Note(icon: Icons.check_circle_outline, color: p.good, title: l.recoverKeepsTitle, text: l.recoverKeeps),
        const SizedBox(height: 12),
        _Note(icon: Icons.info_outline, color: p.warn, title: l.recoverCostsTitle, text: l.recoverCosts),
      ],
    );
  }

  Widget _formView(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final more = _continuing;
    return Form(
      key: _form,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(more != null ? l.recoverMoreTitle : l.recoverServersTitle, style: theme.textTheme.titleLarge),
          const SizedBox(height: 8),
          Text(
            more != null ? l.recoverMoreText(more.unrecovered.join(', ')) : l.recoverServersText,
            style: theme.textTheme.bodyMedium?.copyWith(color: p.muted),
          ),
          const SizedBox(height: 16),
          for (final (i, login) in _logins.indexed)
            Card(
              key: ObjectKey(login),
              margin: const EdgeInsets.only(bottom: 12),
              child: Padding(
                padding: const EdgeInsets.fromLTRB(16, 8, 16, 16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Row(
                      children: [
                        Expanded(child: Text(l.recoverServer('${i + 1}'), style: theme.textTheme.titleSmall)),
                        if (_logins.length > 1)
                          IconButton(
                            key: Key('recover.$i.remove'),
                            tooltip: l.recoverRemoveServer,
                            icon: const Icon(Icons.close),
                            onPressed: () => setState(() {
                              _logins.remove(login);
                              login.dispose();
                            }),
                          )
                        else
                          const SizedBox(height: 48),
                      ],
                    ),
                    SshLoginFields(login: login, keyPrefix: 'recover.$i', passwordHelp: l.recoverPasswordHelp),
                  ],
                ),
              ),
            ),
          Align(
            alignment: Alignment.centerLeft,
            child: TextButton.icon(
              key: const Key('recover.add'),
              onPressed: () => setState(() => _logins.add(SshLogin())),
              icon: const Icon(Icons.add),
              label: Text(l.recoverAddServer),
            ),
          ),
          if (_formError != null) ...[
            const SizedBox(height: 8),
            Text(_formError!, style: TextStyle(color: theme.colorScheme.error)),
          ],
          const SizedBox(height: 16),
          FilledButton(
            key: const Key('recover.start'),
            onPressed: _start,
            child: Text(more != null ? l.recoverStartMore : l.recoverStart),
          ),
        ],
      ),
    );
  }

  Widget _progressView(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        switch (_phase) {
          _Phase.running => Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(l.recoverRunning, style: theme.textTheme.titleLarge),
              const SizedBox(height: 4),
              Text(l.recoverRunningText),
            ],
          ),
          _Phase.done => _outcome(context),
          _ => _failure(context),
        },
        const SizedBox(height: 16),
        for (final s in _order) _serverCard(context, s),
      ],
    );
  }

  Widget _outcome(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final r = _result ?? const {};
    final servers = [
      for (final s in (r['servers'] as List?) ?? const [])
        if (s is Map) '${s['name'] ?? ''}',
    ];
    final others = [for (final o in (r['others'] as List?) ?? const []) '$o'];
    final cluster = AppScope.of(context).cluster;
    final name = '${r['cluster_name'] ?? cluster?.name ?? ''}';
    // One server of several on the new root: apps accept a new root only
    // when two servers announce it (docs/M3.md 7.8, 12.3).
    final total = cluster?.servers ?? servers.length;
    final oneOfSeveral = total <= 1 && others.isNotEmpty;
    return Column(
      key: const Key('recover.outcome.done'),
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
                        l.recoverDone(name),
                        style: theme.textTheme.titleLarge?.copyWith(color: p.onGoodSoft),
                      ),
                    ),
                  ],
                ),
                if (servers.isNotEmpty) ...[
                  const SizedBox(height: 8),
                  Text(l.recoverDoneServers(servers.join(', ')), style: TextStyle(color: p.onGoodSoft)),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),
        Text(l.recoverNextTitle, style: theme.textTheme.titleMedium),
        const SizedBox(height: 8),
        if (oneOfSeveral)
          _Note(
            key: const Key('recover.next.oneServer'),
            icon: Icons.warning_amber,
            color: p.warn,
            text: l.recoverNextOneServer,
            tone: Tone.warn,
          )
        else
          _Note(
            key: const Key('recover.next.devices'),
            icon: Icons.devices_outlined,
            color: p.good,
            text: l.recoverNextDevices,
          ),
        const SizedBox(height: 12),
        _Note(icon: Icons.phonelink_erase_outlined, color: p.muted, text: l.recoverNextOldAdmin),
        if (others.isNotEmpty) ...[
          const SizedBox(height: 12),
          _Note(
            key: const Key('recover.next.others'),
            icon: Icons.dns_outlined,
            color: p.primary,
            text: l.recoverNextOthers(others.join(', ')),
          ),
        ],
      ],
    );
  }

  Widget _failure(BuildContext context) {
    final l = context.l;
    final e = _error ?? CoreException('failed', '');
    final moved = [
      for (final s in _order)
        if (_state(s) case _ServerState.moved || _ServerState.already) s,
    ];
    // Recovery-specific wording for codes whose general text says less.
    final text = switch (e) {
      CoreException(code: ErrorCode.foreignCluster) => l.recoverErrForeign,
      CoreException(code: ErrorCode.alreadyInitialized) => l.recoverErrInitialized,
      _ => null,
    };
    return Column(
      key: const Key('recover.outcome.failed'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        InlineError(error: e, text: text),
        const SizedBox(height: 8),
        Text(moved.isEmpty ? l.recoverFailedNothing : l.recoverFailedPartly(moved.join(', '))),
      ],
    );
  }

  Widget _serverCard(BuildContext context, String server) {
    final l = context.l;
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final p = KvnTokens.of(context).palette;
    final st = _state(server);
    final steps = _steps[server] ?? const {};
    final extra = [
      for (final id in steps.keys)
        if (!recoverSteps.contains(id)) id,
    ];
    final Widget icon = switch (st) {
      _ServerState.waiting || _ServerState.unchanged => Icon(Icons.circle_outlined, color: scheme.outlineVariant),
      _ServerState.loggingIn || _ServerState.moving => SizedBox(
        width: 20,
        height: 20,
        child: CircularProgressIndicator(strokeWidth: 2, color: p.primary),
      ),
      _ServerState.loggedIn => Icon(Icons.check_circle_outline, color: p.good),
      _ServerState.moved || _ServerState.already => Icon(Icons.check_circle, color: p.good),
      _ServerState.failed => Icon(Icons.cancel, color: scheme.error),
    };
    final label = switch (st) {
      _ServerState.waiting => l.recoverServerWaiting,
      _ServerState.loggingIn => l.recoverServerLoggingIn,
      _ServerState.loggedIn => l.recoverServerLoggedIn,
      _ServerState.moving => l.recoverServerMoving,
      _ServerState.moved => l.recoverServerMoved,
      _ServerState.already => l.recoverServerAlready,
      _ServerState.unchanged => l.recoverServerUnchanged,
      _ServerState.failed => l.recoverServerFailed,
    };
    final open = st == _ServerState.loggingIn || st == _ServerState.moving || st == _ServerState.failed;
    final hostKey = _hostKeys[server];
    return Card(
      key: Key('recover.server.$server'),
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 8),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            ListTile(
              leading: SizedBox(width: 24, child: Center(child: icon)),
              title: Text(server.isEmpty ? '—' : server, style: theme.textTheme.titleMedium),
              trailing: Text(
                label,
                key: Key('recover.state.$server.${st.name}'),
                style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
              ),
            ),
            if (hostKey != null)
              Padding(
                padding: const EdgeInsets.fromLTRB(72, 0, 16, 8),
                child: SelectableText(
                  l.recoverHostKey(hostKey),
                  style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
                ),
              ),
            if (open) ...[
              Divider(height: 1, indent: 16, endIndent: 16, color: p.hairline),
              for (final id in [...recoverSteps, ...extra])
                if (steps[id] != null || (_phase == _Phase.running && st != _ServerState.failed))
                  StepTile(keyPrefix: '$server/', id: id, step: steps[id], active: _phase == _Phase.running),
            ],
          ],
        ),
      ),
    );
  }
}

/// A sentence with an icon, optionally on a soft tone: one point of an
/// explanation.
class _Note extends StatelessWidget {
  const _Note({super.key, required this.icon, required this.color, required this.text, this.title, this.tone});

  final IconData icon;
  final Color color;
  final String? title;
  final String text;
  final Tone? tone;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = tone?.colors(context);
    final fg = colors?.$2;
    return Card(
      color: colors?.$1,
      margin: EdgeInsets.zero,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(icon, color: fg ?? color),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  if (title != null) ...[
                    Text(title!, style: theme.textTheme.titleSmall?.copyWith(color: fg)),
                    const SizedBox(height: 4),
                  ],
                  Text(text, style: theme.textTheme.bodyMedium?.copyWith(color: fg)),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
