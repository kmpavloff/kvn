import 'package:material_ui/material_ui.dart';

import '../core/kvn_core.dart';
import '../core/models.dart';
import '../state/app_controller.dart';
import 'accept_invite.dart';
import 'admin_common.dart';
import 'common.dart';
import 'format.dart';
import 'new_device.dart';
import 'theme.dart';

/// The delivery line of a change ("delivered to 1 of 2 servers").
final _delivered = RegExp(r'delivered to (\d+) of (\d+)');

/// Main device, "Add an administrator device" (docs/ADMINS.md, 3.3 and 8):
/// the role (co-owner by default, or helper) explained in one sentence
/// each, then the one-time invitation `kvn://a/` as a QR with copy and
/// share, valid one hour; then the new device's answer (`kvn://r/`) by
/// camera, paste or file, which opens the confirmation.
class AddAdminDeviceScreen extends StatefulWidget {
  const AddAdminDeviceScreen({super.key});

  @override
  State<AddAdminDeviceScreen> createState() => _AddAdminDeviceScreenState();
}

class _AddAdminDeviceScreenState extends State<AddAdminDeviceScreen> {
  final _name = TextEditingController();
  bool _ssh = true;
  Pairing? _pairing;
  Object? _error;
  bool _busy = false;

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  Future<void> _create() async {
    final app = AppScope.read(context);
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final r = await app.core.call('admin.pair', {
        if (_name.text.trim().isNotEmpty) 'name': _name.text.trim(),
        'ssh': _ssh,
        'ttl_sec': 3600,
      });
      if (mounted) setState(() => _pairing = Pairing.fromJson(r));
    } catch (e) {
      if (mounted) setState(() => _error = e);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return Scaffold(
      appBar: AppBar(title: Text(l.adminsAdd)),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Constrained(
            maxWidth: 560,
            child: _pairing == null ? _chooseView(context) : _inviteView(context, _pairing!),
          ),
        ),
      ),
    );
  }

  Widget _chooseView(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(l.pairIntro, style: theme.textTheme.bodyLarge),
        SectionTitle(l.pairRoleTitle),
        RadioGroup<bool>(
          groupValue: _ssh,
          onChanged: (v) => setState(() => _ssh = v ?? true),
          child: Column(
            children: [
              RadioListTile<bool>(
                key: const Key('pair.coOwner'),
                value: true,
                isThreeLine: true,
                title: Text(l.adminRoleCoOwner),
                subtitle: Text(l.pairCoOwnerText),
              ),
              RadioListTile<bool>(
                key: const Key('pair.helper'),
                value: false,
                isThreeLine: true,
                title: Text(l.adminRoleHelper),
                subtitle: Text(l.pairHelperText),
              ),
            ],
          ),
        ),
        const SizedBox(height: 16),
        TextField(
          key: const Key('pair.name'),
          controller: _name,
          maxLength: 32,
          textCapitalization: TextCapitalization.sentences,
          decoration: InputDecoration(
            labelText: l.pairNameLabel,
            hintText: l.pairNameHint,
            helperText: l.pairNameHelp,
          ),
        ),
        if (_error != null) ...[const SizedBox(height: 16), InlineError(error: _error!)],
        const SizedBox(height: 24),
        FilledButton(
          key: const Key('pair.create'),
          onPressed: _busy ? null : _create,
          child: _busy ? const ButtonSpinner() : Text(l.pairCreate),
        ),
      ],
    );
  }

  Widget _inviteView(BuildContext context, Pairing pr) {
    final l = context.l;
    final theme = Theme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(l.pairShowText, style: theme.textTheme.bodyLarge, textAlign: TextAlign.center),
        const SizedBox(height: 24),
        QrBox(key: const Key('pair.qr'), data: pr.link),
        const SizedBox(height: 12),
        Text(
          [
            pr.ssh ? l.adminRoleCoOwner : l.adminRoleHelper,
            if (pr.expiresAt != null) l.pairValidUntil(formatDateTime(l, pr.expiresAt!)),
          ].join(' · '),
          key: const Key('pair.expiry'),
          style: theme.textTheme.bodyMedium,
          textAlign: TextAlign.center,
        ),
        const SizedBox(height: 16),
        LinkActions(link: pr.link, shareText: l.pairShareText(pr.link), keyPrefix: 'pair'),
        const SizedBox(height: 16),
        Text(l.pairHowTo, style: theme.textTheme.bodySmall),
        const SizedBox(height: 24),
        FilledButton.icon(
          key: const Key('pair.next'),
          onPressed: () => Navigator.pushReplacement(
            context,
            MaterialPageRoute<void>(builder: (_) => const AdminAnswerScreen()),
          ),
          icon: const Icon(Icons.qr_code_scanner),
          label: Text(l.pairNext),
        ),
      ],
    );
  }
}

/// Main device: the new device's answer (`kvn://r/`) by camera, paste or
/// file, then the confirmation.
class AdminAnswerScreen extends StatefulWidget {
  const AdminAnswerScreen({super.key});

  @override
  State<AdminAnswerScreen> createState() => _AdminAnswerScreenState();
}

class _AdminAnswerScreenState extends State<AdminAnswerScreen> {
  final _text = TextEditingController();
  Object? _error;

  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  void _open(String link) {
    if (!isAdminRequest(link)) {
      setState(() => _error = CoreException('pairing_invalid', ''));
      return;
    }
    Navigator.pushReplacement(context, MaterialPageRoute<void>(builder: (_) => AdminGrantScreen(request: link)));
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return Scaffold(
      appBar: AppBar(title: Text(l.answerTitle)),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Constrained(
            maxWidth: 560,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(l.answerIntro, style: Theme.of(context).textTheme.bodyLarge),
                const SizedBox(height: 24),
                LinkInput(
                  fieldKey: const Key('answer.link'),
                  controller: _text,
                  label: l.answerLabel,
                  hint: 'kvn://r/…',
                  scanPrompt: l.answerScanPrompt,
                  pasteEmpty: l.answerClipboardEmpty,
                  onLink: _open,
                  busy: false,
                ),
                if (_error != null) ...[
                  const SizedBox(height: 16),
                  InlineError(error: _error!, text: l.answerNotRequest),
                ],
                const SizedBox(height: 24),
                FilledButton(
                  key: const Key('answer.continue'),
                  onPressed: () {
                    final link = extractInviteLink(_text.text);
                    if (link == null) {
                      setState(() => _error = CoreException('pairing_invalid', ''));
                    } else {
                      _open(link);
                    }
                  },
                  child: Text(l.continueAction),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

enum _GrantPhase { loading, confirm, granting, done }

/// Main device: the confirmation of a new admin device (admin.inspect_request,
/// no network) with its name, platform and fingerprint, an explicit "I
/// compared the code with the other screen" before the grant; then the
/// grant (admin.grant) and its outcome: delivery and, for a co-owner, the
/// server login per server.
class AdminGrantScreen extends StatefulWidget {
  const AdminGrantScreen({super.key, required this.request});

  /// `kvn://r/...`.
  final String request;

  @override
  State<AdminGrantScreen> createState() => _AdminGrantScreenState();
}

class _AdminGrantScreenState extends State<AdminGrantScreen> {
  _GrantPhase _phase = _GrantPhase.loading;
  AdminRequestInfo? _info;
  final _name = TextEditingController();
  bool _compared = false;
  Object? _error;

  // The outcome.
  Map<String, dynamic>? _result;
  List<String> _log = const [];
  bool _notDelivered = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _inspect());
  }

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  Future<void> _inspect() async {
    try {
      final r = await AppScope.read(context).core.call('admin.inspect_request', {'request': widget.request});
      final info = AdminRequestInfo.fromJson(r);
      if (!mounted) return;
      setState(() {
        _info = info;
        _name.text = info.name;
        _phase = _GrantPhase.confirm;
      });
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = e;
          _phase = _GrantPhase.confirm;
        });
      }
    }
  }

  Future<void> _grant() async {
    final app = AppScope.read(context);
    final info = _info!;
    setState(() {
      _phase = _GrantPhase.granting;
      _error = null;
    });
    try {
      final name = _name.text.trim();
      final r = await app.core.callWithLog('admin.grant', {
        'request': widget.request,
        if (name.isNotEmpty && name != info.name) 'name': name,
      });
      if (!mounted) return;
      setState(() {
        _result = r.result;
        _log = r.log;
        _phase = _GrantPhase.done;
      });
    } on CoreException catch (e) {
      if (!mounted) return;
      setState(() {
        if (e.code == ErrorCode.notDelivered) {
          // The grant is saved and goes with the next command; the new
          // device waits for it.
          _notDelivered = true;
          _result = {'name': _grantName(info), 'ssh': info.ssh};
          _log = e.log;
          _phase = _GrantPhase.done;
        } else {
          _error = e;
          _phase = _GrantPhase.confirm;
        }
      });
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = e;
          _phase = _GrantPhase.confirm;
        });
      }
    }
  }

  String _grantName(AdminRequestInfo info) => _name.text.trim().isNotEmpty ? _name.text.trim() : info.name;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return PopScope(
      canPop: _phase != _GrantPhase.granting,
      child: Scaffold(
        appBar: AppBar(title: Text(l.grantTitle)),
        body: SafeArea(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: Constrained(
              maxWidth: 560,
              child: switch (_phase) {
                _GrantPhase.loading => const Center(child: CircularProgressIndicator()),
                _GrantPhase.done => _doneView(context),
                _ => _confirmView(context),
              },
            ),
          ),
        ),
      ),
    );
  }

  Widget _confirmView(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final info = _info;
    if (info == null) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          InlineError(
            error: _error ?? CoreException('pairing_invalid', ''),
            text: _error is CoreException && (_error as CoreException).code != ErrorCode.pairingInvalid
                ? null
                : l.answerNotRequest,
          ),
          const SizedBox(height: 16),
          OutlinedButton(onPressed: () => Navigator.pop(context), child: Text(l.close)),
        ],
      );
    }
    final granting = _phase == _GrantPhase.granting;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        IconBadge(icon: platformIcon(info.platform), size: 72),
        const SizedBox(height: 16),
        Text(
          l.grantNewDevice(info.name, platformName(l, info.platform)),
          key: const Key('grant.device'),
          style: theme.textTheme.titleLarge,
          textAlign: TextAlign.center,
        ),
        const SizedBox(height: 16),
        FingerprintBox(fingerprint: info.fingerprint),
        const SizedBox(height: 8),
        Text(l.grantCompareText, style: theme.textTheme.bodyMedium, textAlign: TextAlign.center),
        const SizedBox(height: 16),
        NoteCard(
          icon: info.ssh ? Icons.admin_panel_settings_outlined : Icons.manage_accounts_outlined,
          title: info.ssh ? l.adminRoleCoOwner : l.adminRoleHelper,
          text: info.ssh ? l.grantCanCoOwner : l.grantCanHelper,
        ),
        if (!info.valid) ...[
          const SizedBox(height: 16),
          InlineError(error: CoreException(info.error, info.message)),
        ] else ...[
          const SizedBox(height: 16),
          TextField(
            key: const Key('grant.name'),
            controller: _name,
            maxLength: 32,
            enabled: !granting,
            textCapitalization: TextCapitalization.sentences,
            decoration: InputDecoration(labelText: l.adminDeviceName),
          ),
          const SizedBox(height: 8),
          NoteCard(icon: Icons.warning_amber, tone: Tone.warn, text: l.grantWarning),
          const SizedBox(height: 8),
          CheckboxListTile(
            key: const Key('grant.compared'),
            contentPadding: EdgeInsets.zero,
            controlAffinity: ListTileControlAffinity.leading,
            value: _compared,
            onChanged: granting ? null : (v) => setState(() => _compared = v ?? false),
            title: Text(l.grantCompared),
          ),
          if (_error != null) ...[const SizedBox(height: 8), InlineError(error: _error!)],
          const SizedBox(height: 16),
          if (granting) ...[
            const LinearProgressIndicator(),
            const SizedBox(height: 8),
            Text(l.grantRunning, textAlign: TextAlign.center),
            const SizedBox(height: 16),
          ],
          FilledButton(
            key: const Key('grant.confirm'),
            onPressed: _compared && !granting ? _grant : null,
            child: Text(l.grantAction),
          ),
        ],
        const SizedBox(height: 8),
        TextButton(onPressed: granting ? null : () => Navigator.pop(context), child: Text(l.cancel)),
      ],
    );
  }

  Widget _doneView(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final r = _result ?? const {};
    final name = '${r['name'] ?? _info?.name ?? ''}';
    final ssh = r['ssh'] == true;
    final servers = SshServerResult.listFrom(r['ssh_servers']);
    final m = _log.map(_delivered.firstMatch).whereType<RegExpMatch>().firstOrNull;
    final ok = [for (final s in servers) if (s.ok) s.server];
    final pending = [for (final s in servers) if (!s.ok) s.server];
    return Column(
      key: const Key('grant.done'),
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
                        l.grantDone(name),
                        style: theme.textTheme.titleLarge?.copyWith(color: p.onGoodSoft),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                if (m != null)
                  Text(
                    l.grantDelivered(m.group(1)!, m.group(2)!),
                    key: const Key('grant.delivered'),
                    style: TextStyle(color: p.onGoodSoft),
                  ),
                if (ssh && ok.isNotEmpty)
                  Text(l.grantSshServers(ok.join(', ')), style: TextStyle(color: p.onGoodSoft)),
              ],
            ),
          ),
        ),
        if (_notDelivered) ...[
          const SizedBox(height: 12),
          NoteCard(icon: Icons.cloud_off_outlined, tone: Tone.warn, text: l.grantNotDelivered),
        ],
        if (ssh && pending.isNotEmpty) ...[
          const SizedBox(height: 12),
          NoteCard(
            key: const Key('grant.sshPending'),
            icon: Icons.key_outlined,
            tone: Tone.warn,
            text: l.grantSshPending(pending.join(', ')),
          ),
        ],
        const SizedBox(height: 12),
        Text(l.grantNext, style: theme.textTheme.bodyMedium),
        const SizedBox(height: 24),
        FilledButton(key: const Key('grant.close'), onPressed: () => Navigator.pop(context), child: Text(l.done)),
      ],
    );
  }
}
