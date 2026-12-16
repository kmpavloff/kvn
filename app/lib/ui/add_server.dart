import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../core/kvn_core.dart';
import '../state/app_controller.dart';
import 'common.dart';
import 'format.dart';
import 'messages.dart';
import 'ssh_key.dart';
import 'theme.dart';

enum _Phase { form, running, done, failed }

final _fingerprint = RegExp(r'SHA256:[A-Za-z0-9+/=]+');

/// The add-server wizard: SSH login (password or key, with a passphrase
/// field when the key is encrypted), optional settings, then the setup
/// steps live from the operation's events, with cancel. The password and
/// the passphrase go into the request only and are cleared from the form
/// as soon as the request is built; nothing stores them. The key is
/// cleared too, and put back only if the core refuses the passphrase
/// (missing or wrong: nothing reached the server), so only the passphrase
/// is typed again.
class AddServerScreen extends StatefulWidget {
  const AddServerScreen({super.key});

  @override
  State<AddServerScreen> createState() => _AddServerScreenState();
}

class _AddServerScreenState extends State<AddServerScreen> {
  final _form = GlobalKey<FormState>();
  final _host = TextEditingController();
  final _port = TextEditingController(text: '22');
  final _user = TextEditingController(text: 'root');
  final _password = TextEditingController();
  final _key = TextEditingController();
  final _passphrase = TextEditingController();
  final _name = TextEditingController();
  final _address = TextEditingController();
  final _vlessPort = TextEditingController(text: '443');
  final _sni = TextEditingController();
  final _hostKey = TextEditingController();
  bool _useKey = false;
  bool _skipUpgrade = false;
  bool _showPassword = false;
  bool _showPassphrase = false;

  /// The core asked for a passphrase the form did not see the key needs.
  bool _askPassphrase = false;

  /// Why the core refused the passphrase (missing or wrong).
  String? _passphraseError;

  _Phase _phase = _Phase.form;
  Operation? _op;
  StreamSubscription<OperationProgress>? _sub;
  final Map<String, StepProgress> _steps = {};
  final List<String> _extraSteps = [];
  final List<String> _logs = [];
  DownloadProgress? _download;
  String? _trustedKey;
  Map<String, dynamic>? _result;
  Object? _error;
  bool _cancelling = false;
  final _scroll = ScrollController();

  @override
  void dispose() {
    _sub?.cancel();
    _scroll.dispose();
    for (final c in [_host, _port, _user, _password, _key, _passphrase, _name, _address, _vlessPort, _sni, _hostKey]) {
      c.dispose();
    }
    super.dispose();
  }

  bool get _keyEncrypted => sshKeyEncrypted(_key.text);

  bool get _passphraseShown => _useKey && (_askPassphrase || _keyEncrypted);

  Future<void> _start() async {
    if (!_form.currentState!.validate()) return;
    final app = AppScope.read(context);
    final l = context.l;
    final key = _useKey ? _key.text.trim() : '';
    final req = <String, Object?>{
      'host': _host.text.trim(),
      'port': int.tryParse(_port.text.trim()) ?? 22,
      'user': _user.text.trim().isEmpty ? 'root' : _user.text.trim(),
      if (!_useKey && _password.text.isNotEmpty) 'password': _password.text,
      if (key.isNotEmpty) 'identity_pem': '$key\n',
      if (key.isNotEmpty && _passphraseShown && _passphrase.text.isNotEmpty) 'identity_passphrase': _passphrase.text,
      if (_hostKey.text.trim().isNotEmpty) 'host_key': _hostKey.text.trim(),
      if (_name.text.trim().isNotEmpty) 'name': _name.text.trim(),
      if (_address.text.trim().isNotEmpty) 'address': _address.text.trim(),
      'vless_port': int.tryParse(_vlessPort.text.trim()) ?? 443,
      if (_sni.text.trim().isNotEmpty) 'sni': _sni.text.trim(),
      'skip_upgrade': _skipUpgrade,
    };
    // The secrets are in the request now; the form forgets them.
    _password.clear();
    _key.clear();
    _passphrase.clear();
    setState(() {
      _passphraseError = null;
      _phase = _Phase.running;
      _steps.clear();
      _extraSteps.clear();
      _logs.clear();
      _download = null;
      _trustedKey = null;
      _result = null;
      _error = null;
      _cancelling = false;
    });
    try {
      await app.prepareAdminAssets();
    } catch (e) {
      setState(() {
        _phase = _Phase.failed;
        _error = e;
      });
      return;
    }
    final op = app.core.start('server.add', req);
    _op = op;
    _sub = op.progress.listen(_onProgress);
    try {
      final r = await op.result;
      await app.reloadCluster();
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
          // Refused before anything reached the server: back to the form
          // with the key, to type the passphrase again.
          _phase = _Phase.form;
          _key.text = key;
          _askPassphrase = true;
          _passphraseError = errorText(l, e);
        } else {
          _phase = _Phase.failed;
          _error = e;
        }
      });
    } finally {
      // The outcome is at the top.
      if (mounted && _scroll.hasClients) {
        unawaited(_scroll.animateTo(0, duration: const Duration(milliseconds: 300), curve: Curves.easeOut));
      }
      await _sub?.cancel();
      _sub = null;
    }
  }

  void _onProgress(OperationProgress p) {
    setState(() {
      switch (p) {
        case StepProgress():
          if (!serverAddSteps.contains(p.step) && !_extraSteps.contains(p.step)) _extraSteps.add(p.step);
          // "progress" lines refine a running step; keep its state.
          final prev = _steps[p.step];
          _steps[p.step] = p.status == 'progress' && prev != null
              ? StepProgress(
                  step: p.step,
                  title: p.title,
                  status: prev.status,
                  message: p.message,
                  messageId: p.messageId,
                  messageArgs: p.messageArgs,
                )
              : p;
        case LogProgress():
          _logs.add(p.text);
          if (p.text.contains('trusting host key')) _trustedKey = _fingerprint.firstMatch(p.text)?.group(0);
        case DownloadProgress():
          _download = p;
      }
    });
  }

  Future<void> _cancel() async {
    final l = context.l;
    final ok = await confirm(
      context,
      title: l.serverAddCancelTitle,
      text: l.serverAddCancelText,
      action: l.serverAddCancelAction,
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
        if (!didPop && _phase == _Phase.running) _cancel();
      },
      child: Scaffold(
        appBar: AppBar(title: Text(l.serverAddTitle)),
        bottomNavigationBar: _actions(context),
        body: SafeArea(
          child: SingleChildScrollView(
            controller: _scroll,
            padding: const EdgeInsets.all(24),
            child: Constrained(
              maxWidth: 600,
              child: switch (_phase) {
                _Phase.form => _formView(context),
                _ => _progressView(context),
              },
            ),
          ),
        ),
      ),
    );
  }

  Widget _formView(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    String? required(String? v) => (v == null || v.trim().isEmpty) ? l.fieldRequired : null;
    String? port(String? v) {
      final n = int.tryParse((v ?? '').trim());
      return n == null || n < 1 || n > 65535 ? l.fieldPort : null;
    }

    return Form(
      key: _form,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(l.serverAddIntro, style: theme.textTheme.bodyLarge),
          const SizedBox(height: 24),
          TextFormField(
            key: const Key('server.host'),
            controller: _host,
            autocorrect: false,
            enableSuggestions: false,
            keyboardType: TextInputType.url,
            decoration: InputDecoration(labelText: l.serverHost, hintText: '203.0.113.5'),
            validator: required,
          ),
          const SizedBox(height: 16),
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Expanded(
                flex: 2,
                child: TextFormField(
                  key: const Key('server.user'),
                  controller: _user,
                  autocorrect: false,
                  enableSuggestions: false,
                  decoration: InputDecoration(labelText: l.serverUser, helperText: l.serverUserHelp),
                ),
              ),
              const SizedBox(width: 16),
              Expanded(
                child: TextFormField(
                  key: const Key('server.port'),
                  controller: _port,
                  keyboardType: TextInputType.number,
                  inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                  decoration: InputDecoration(labelText: l.serverSshPort),
                  validator: port,
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          SegmentedButton<bool>(
            segments: [
              ButtonSegment(value: false, label: Text(l.serverAuthPassword), icon: const Icon(Icons.password)),
              ButtonSegment(value: true, label: Text(l.serverAuthKey), icon: const Icon(Icons.key)),
            ],
            selected: {_useKey},
            onSelectionChanged: (s) => setState(() => _useKey = s.first),
          ),
          const SizedBox(height: 16),
          if (!_useKey)
            TextFormField(
              key: const Key('server.password'),
              controller: _password,
              obscureText: !_showPassword,
              autocorrect: false,
              enableSuggestions: false,
              enableIMEPersonalizedLearning: false,
              autofillHints: const <String>[],
              decoration: InputDecoration(
                labelText: l.serverPassword,
                helperText: l.serverPasswordHelp,
                helperMaxLines: 3,
                suffixIcon: IconButton(
                  tooltip: _showPassword ? l.hidePassword : l.showPassword,
                  icon: Icon(_showPassword ? Icons.visibility_off : Icons.visibility),
                  onPressed: () => setState(() => _showPassword = !_showPassword),
                ),
              ),
            )
          else ...[
            TextFormField(
              key: const Key('server.key'),
              controller: _key,
              minLines: 3,
              maxLines: 6,
              autocorrect: false,
              enableSuggestions: false,
              enableIMEPersonalizedLearning: false,
              style: theme.textTheme.bodySmall?.copyWith(fontFamily: 'monospace'),
              decoration: InputDecoration(
                labelText: l.serverKey,
                helperText: l.serverKeyHelp,
                helperMaxLines: 3,
                hintText: '-----BEGIN OPENSSH PRIVATE KEY-----',
              ),
              // Shows or hides the passphrase field.
              onChanged: (_) => setState(() {}),
            ),
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton.icon(
                onPressed: () async {
                  final picked = await AppScope.read(context).platform.pickFile();
                  if (mounted && picked?.kind == 'text' && picked!.text != null) {
                    setState(() => _key.text = picked.text!.trim());
                  }
                },
                icon: const Icon(Icons.file_open_outlined),
                label: Text(l.serverKeyFromFile),
              ),
            ),
            if (_passphraseShown)
              TextFormField(
                key: const Key('server.passphrase'),
                controller: _passphrase,
                obscureText: !_showPassphrase,
                autocorrect: false,
                enableSuggestions: false,
                enableIMEPersonalizedLearning: false,
                autofillHints: const <String>[],
                decoration: InputDecoration(
                  labelText: l.serverKeyPassphrase,
                  helperText: l.serverKeyPassphraseHelp,
                  helperMaxLines: 3,
                  errorText: _passphraseError,
                  errorMaxLines: 3,
                  suffixIcon: IconButton(
                    tooltip: _showPassphrase ? l.hidePassphrase : l.showPassphrase,
                    icon: Icon(_showPassphrase ? Icons.visibility_off : Icons.visibility),
                    onPressed: () => setState(() => _showPassphrase = !_showPassphrase),
                  ),
                ),
                validator: (v) => _keyEncrypted && (v == null || v.isEmpty) ? l.fieldRequired : null,
                onChanged: (_) {
                  if (_passphraseError != null) setState(() => _passphraseError = null);
                },
              ),
          ],
          const SizedBox(height: 8),
          Theme(
            data: theme.copyWith(dividerColor: Colors.transparent),
            child: ExpansionTile(
              tilePadding: EdgeInsets.zero,
              title: Text(l.serverAdvanced),
              childrenPadding: const EdgeInsets.only(top: 8),
              children: [
                TextFormField(
                  controller: _name,
                  decoration: InputDecoration(labelText: l.serverName, helperText: l.serverNameHelp),
                ),
                const SizedBox(height: 16),
                TextFormField(
                  controller: _address,
                  autocorrect: false,
                  decoration: InputDecoration(
                    labelText: l.serverAddress,
                    helperText: l.serverAddressHelp,
                    helperMaxLines: 2,
                  ),
                ),
                const SizedBox(height: 16),
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(
                      child: TextFormField(
                        key: const Key('server.vless'),
                        controller: _vlessPort,
                        keyboardType: TextInputType.number,
                        inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                        decoration: InputDecoration(labelText: l.serverVlessPort),
                        validator: port,
                      ),
                    ),
                    const SizedBox(width: 16),
                    Expanded(
                      flex: 2,
                      child: TextFormField(
                        controller: _sni,
                        autocorrect: false,
                        decoration: InputDecoration(labelText: l.serverSni, hintText: 'www.samsung.com'),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 16),
                TextFormField(
                  controller: _hostKey,
                  autocorrect: false,
                  decoration: InputDecoration(
                    labelText: l.serverHostKey,
                    helperText: l.serverHostKeyHelp,
                    helperMaxLines: 3,
                    hintText: 'SHA256:…',
                  ),
                ),
                CheckboxListTile(
                  key: const Key('server.skipUpgrade'),
                  contentPadding: EdgeInsets.zero,
                  value: _skipUpgrade,
                  onChanged: (v) => setState(() => _skipUpgrade = v ?? false),
                  title: Text(l.serverSkipUpgrade),
                  subtitle: Text(l.serverSkipUpgradeHelp),
                ),
              ],
            ),
          ),
          const SizedBox(height: 24),
          FilledButton(key: const Key('server.start'), onPressed: _start, child: Text(l.serverAddStart)),
        ],
      ),
    );
  }

  Widget? _actions(BuildContext context) {
    final l = context.l;
    if (_phase == _Phase.form) return null;
    final Widget bar = switch (_phase) {
      _Phase.running => OutlinedButton(
        key: const Key('server.cancel'),
        onPressed: _cancelling ? null : _cancel,
        child: Text(_cancelling ? l.cancelling : l.cancel),
      ),
      _Phase.done => FilledButton(
        key: const Key('server.done'),
        onPressed: () => Navigator.pop(context),
        child: Text(l.done),
      ),
      _ => Row(
        children: [
          Expanded(
            child: OutlinedButton(onPressed: () => Navigator.pop(context), child: Text(l.close)),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: FilledButton(
              key: const Key('server.retry'),
              onPressed: () => setState(() => _phase = _Phase.form),
              child: Text(l.serverAddRetry),
            ),
          ),
        ],
      ),
    };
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

  Widget _progressView(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final order = [...serverAddSteps, ..._extraSteps];
    final dl = _download;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (_phase == _Phase.running) ...[
          Text(l.serverAddRunning, style: theme.textTheme.titleLarge),
          const SizedBox(height: 4),
          Text(l.serverAddRunningText),
        ] else if (_phase == _Phase.done) ...[
          _ResultCard(
            result: _result ?? const {},
            warnings: [
              for (final id in order)
                if (_steps[id] case final s? when s.status == 'warning')
                  '${stepTitle(l, id, s.title)}: ${stepMessage(l, s)}',
            ],
          ),
        ] else ...[
          InlineError(error: _error ?? CoreException('failed', '')),
        ],
        if (_trustedKey != null) ...[
          const SizedBox(height: 16),
          Card(
            key: const Key('server.hostkey'),
            child: ListTile(
              leading: const Icon(Icons.fingerprint),
              title: Text(l.serverHostKeyTrusted),
              subtitle: SelectableText('$_trustedKey\n${l.serverHostKeyTrustedText}', style: theme.textTheme.bodySmall),
            ),
          ),
        ],
        if (dl != null && _phase == _Phase.running && (dl.total < 0 || dl.done < dl.total)) ...[
          const SizedBox(height: 16),
          Text(l.downloading(dl.asset, formatBytes(l, dl.done))),
          const SizedBox(height: 4),
          LinearProgressIndicator(value: dl.total > 0 ? dl.done / dl.total : null),
        ],
        const SizedBox(height: 16),
        Card(
          child: Padding(
            padding: const EdgeInsets.symmetric(vertical: 8),
            child: Column(
              children: [
                for (final id in order)
                  if (_steps[id] != null || _phase == _Phase.running)
                    StepTile(id: id, step: _steps[id], active: _phase == _Phase.running),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

/// One step of a long operation: its state icon, title and message in
/// the app's language (server.add, server.upgrade).
class StepTile extends StatelessWidget {
  const StepTile({super.key, required this.id, required this.step, required this.active, this.keyPrefix = ''});

  final String id;

  /// Tells apart the tiles of several servers ("vps1/").
  final String keyPrefix;
  final StepProgress? step;

  /// The operation still runs (a "running" step of a finished operation
  /// was interrupted).
  final bool active;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final scheme = Theme.of(context).colorScheme;
    final p = KvnTokens.of(context).palette;
    final s = step;
    final Widget icon = switch (s?.status) {
      null => Icon(Icons.circle_outlined, color: scheme.outlineVariant),
      'running' when !active => Icon(Icons.stop_circle_outlined, color: scheme.error),
      'running' => SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2, color: p.primary)),
      'done' => Icon(Icons.check_circle, color: p.good),
      'skipped' => Icon(Icons.remove_circle_outline, color: scheme.outline),
      'warning' => Icon(Icons.warning_amber, color: p.warn),
      'failed' => Icon(Icons.cancel, color: scheme.error),
      _ => Icon(Icons.circle_outlined, color: scheme.outline),
    };
    return ListTile(
      key: Key('step.$keyPrefix$id'),
      dense: true,
      leading: SizedBox(width: 24, child: Center(child: icon)),
      title: Text(stepTitle(l, id, s?.title ?? '')),
      subtitle: s == null ? null : _subtitle(stepMessage(l, s)),
    );
  }
}

Widget? _subtitle(String text) => text.isEmpty ? null : Text(text);

class _ResultCard extends StatelessWidget {
  const _ResultCard({required this.result, required this.warnings});

  final Map<String, dynamic> result;

  /// The steps' warnings in the app's language ("title: message"); the
  /// result's own `warnings` are the core's English text, shown only if
  /// there were no step events.
  final List<String> warnings;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final warnings = this.warnings.isNotEmpty
        ? this.warnings
        : (result['warnings'] as List?)?.whereType<String>().toList() ?? const <String>[];
    final p = KvnTokens.of(context).palette;
    return Card(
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
                    result['existing'] == true ? l.serverAddDoneExisting : l.serverAddDone,
                    style: theme.textTheme.titleLarge?.copyWith(color: p.onGoodSoft),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            InfoRow(label: l.serverName, value: '${result['name'] ?? ''}'),
            InfoRow(label: l.serverSystem, value: '${result['os'] ?? ''} (${result['arch'] ?? ''})'),
            if ('${result['host_key'] ?? ''}'.isNotEmpty)
              InfoRow(label: l.serverHostKey, value: '${result['host_key']}', mono: true),
            for (final w in warnings) Text('⚠ $w', style: theme.textTheme.bodySmall),
            const SizedBox(height: 8),
            Text(l.serverAddDoneNext),
          ],
        ),
      ),
    );
  }
}
