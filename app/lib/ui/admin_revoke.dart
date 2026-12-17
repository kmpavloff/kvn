import 'package:material_ui/material_ui.dart';

import '../core/kvn_core.dart';
import '../core/models.dart';
import '../state/app_controller.dart';
import 'admin_common.dart';
import 'common.dart';
import 'theme.dart';

enum _Phase { choose, revoking, done }

/// Revoking an admin device (docs/ADMINS.md, 5.1 and 8): the device loses
/// control at once; what it signed is taken over by this device — unless
/// it may be in the wrong hands (`discard`). Then the plan
/// (admin.revoke_plan) shows, by group, what disappears and what may be
/// kept: servers stay by default ("turn off if you do not recognise it"),
/// people and devices go by default, including those it only changed
/// (2.1); an item that needs others (a device its person, a person its
/// limits) is switched together with them. The outcome says what happened
/// to the server login of a co-owner and what to do next.
class RevokeAdminScreen extends StatefulWidget {
  const RevokeAdminScreen({super.key, required this.admin});

  final AdminKeyInfo admin;

  @override
  State<RevokeAdminScreen> createState() => _RevokeAdminScreenState();
}

class _RevokeAdminScreenState extends State<RevokeAdminScreen> {
  _Phase _phase = _Phase.choose;
  bool _discard = false;
  RevokePlan? _plan;
  bool _planLoading = false;
  Object? _planError;
  final Set<String> _keep = {};
  Object? _error;
  Map<String, dynamic>? _result;

  String get _name => widget.admin.name.isNotEmpty ? widget.admin.name : widget.admin.printable;

  Future<void> _setDiscard(bool v) async {
    setState(() => _discard = v);
    if (v && _plan == null) await _loadPlan();
  }

  Future<void> _loadPlan() async {
    setState(() {
      _planLoading = true;
      _planError = null;
    });
    try {
      final r = await AppScope.read(context).core.call('admin.revoke_plan', {'key': widget.admin.id, 'discard': true});
      final plan = RevokePlan.fromJson(r);
      if (!mounted) return;
      setState(() {
        _plan = plan;
        _keep
          ..clear()
          ..addAll([
            for (final i in plan.items)
              if (i.choice && i.keep) i.ref,
          ]);
      });
    } catch (e) {
      if (mounted) setState(() => _planError = e);
    } finally {
      if (mounted) setState(() => _planLoading = false);
    }
  }

  /// Keeping an item keeps what it needs; dropping one drops what needs it.
  void _toggle(RevokeItem item, bool keep) {
    final items = _plan!.items;
    final byRef = {for (final i in items) i.ref: i};
    setState(() {
      final todo = [item.ref];
      while (todo.isNotEmpty) {
        final ref = todo.removeLast();
        if (keep) {
          // A ref outside the plan (signed by another key) stays anyway.
          final i = byRef[ref];
          if (i != null && i.choice && _keep.add(ref)) todo.addAll(i.needs);
        } else if (_keep.remove(ref)) {
          todo.addAll([
            for (final i in items)
              if (i.needs.contains(ref)) i.ref,
          ]);
        }
      }
    });
  }

  Future<void> _revoke() async {
    final app = AppScope.read(context);
    setState(() {
      _phase = _Phase.revoking;
      _error = null;
    });
    try {
      final r = await app.core.call('admin.revoke', {
        'key': widget.admin.id,
        'discard': _discard,
        if (_discard && _plan != null) 'keep': [..._keep],
      });
      if (!mounted) return;
      setState(() {
        _result = r;
        _phase = _Phase.done;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        if (e is CoreException && e.code == ErrorCode.notDelivered) {
          // Saved here; it goes with the next command, and the servers
          // pass it on to each other.
          _result = {'not_delivered': true};
          _phase = _Phase.done;
        } else {
          _error = e;
          _phase = _Phase.choose;
        }
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return PopScope(
      canPop: _phase != _Phase.revoking,
      child: Scaffold(
        appBar: AppBar(title: Text(l.revokeTitle(_name))),
        body: SafeArea(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: Constrained(
              maxWidth: 600,
              child: _phase == _Phase.done ? _doneView(context) : _chooseView(context),
            ),
          ),
        ),
      ),
    );
  }

  Widget _chooseView(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final busy = _phase == _Phase.revoking;
    final plan = _plan;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(l.revokeIntro(_name), style: theme.textTheme.bodyLarge),
        const SizedBox(height: 8),
        Text(_discard ? l.revokeDiscardOn : l.revokeKeepAll, style: theme.textTheme.bodyMedium),
        const SizedBox(height: 16),
        Card(
          margin: EdgeInsets.zero,
          child: SwitchListTile(
            key: const Key('revoke.discard'),
            value: _discard,
            onChanged: busy ? null : _setDiscard,
            title: Text(l.revokeDiscard),
            subtitle: Text(l.revokeDiscardText),
          ),
        ),
        if (_discard) ...[
          const SizedBox(height: 16),
          if (_planLoading) const Center(child: CircularProgressIndicator()),
          if (_planError != null) InlineError(error: _planError!),
          if (plan != null) ..._planView(context, plan, busy),
        ],
        if (_error != null) ...[const SizedBox(height: 16), InlineError(error: _error!)],
        const SizedBox(height: 24),
        if (busy) ...[const LinearProgressIndicator(), const SizedBox(height: 16)],
        FilledButton(
          key: const Key('revoke.confirm'),
          style: FilledButton.styleFrom(
            backgroundColor: theme.colorScheme.error,
            foregroundColor: theme.colorScheme.onError,
          ),
          onPressed: busy || (_discard && plan == null) ? null : _revoke,
          child: Text(l.adminRevoke),
        ),
        const SizedBox(height: 8),
        TextButton(onPressed: busy ? null : () => Navigator.pop(context), child: Text(l.cancel)),
        const SizedBox(height: 8),
        Text(l.revokeActNow, style: theme.textTheme.bodySmall?.copyWith(color: p.muted)),
      ],
    );
  }

  List<Widget> _planView(BuildContext context, RevokePlan plan, bool busy) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    List<RevokeItem> of(String g) => [
      for (final i in plan.items)
        if (i.group == g) i,
    ];
    final service = of('service');
    final groups = [
      ('servers', l.revokeGroupServers, l.revokeGroupServersText),
      ('people', l.revokeGroupPeople, l.revokeGroupPeopleText),
      ('devices', l.revokeGroupDevices, l.revokeGroupDevicesText),
      ('other', l.revokeGroupOther, l.revokeGroupOtherText),
    ];
    final choosable = plan.items.where((i) => i.choice).isNotEmpty;
    return [
      if (!choosable) Text(l.revokePlanEmpty, key: const Key('revoke.planEmpty'), style: theme.textTheme.bodyMedium),
      for (final (g, title, text) in groups)
        if (of(g).isNotEmpty) ...[
          SectionTitle(title),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
            child: Text(text, style: theme.textTheme.bodySmall?.copyWith(color: p.muted)),
          ),
          Card(
            margin: EdgeInsets.zero,
            child: Column(
              children: [
                for (final i in of(g))
                  SwitchListTile(
                    key: Key('revoke.item.${i.ref}'),
                    value: i.choice ? _keep.contains(i.ref) : i.keep,
                    onChanged: !i.choice || busy ? null : (v) => _toggle(i, v),
                    title: Text(_itemTitle(context, i)),
                    subtitle: Text(
                      (i.choice ? _keep.contains(i.ref) : i.keep) ? l.revokeItemKept : l.revokeItemGone,
                      style: theme.textTheme.bodySmall,
                    ),
                  ),
              ],
            ),
          ),
        ],
      if (service.isNotEmpty) ...[
        const SizedBox(height: 12),
        Text(l.revokeServiceKept, style: theme.textTheme.bodySmall?.copyWith(color: p.muted)),
      ],
    ];
  }

  String _itemTitle(BuildContext context, RevokeItem i) {
    final l = context.l;
    final name = i.name.isNotEmpty ? i.name : i.id;
    final base = switch (i.kind) {
      'device' when i.client.isNotEmpty => l.revokeDeviceOf(name, i.client),
      'policy' => l.revokeLimitsOf(name),
      _ => name,
    };
    return i.deleted ? l.revokeItemDeleted(base) : base;
  }

  Widget _doneView(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final r = _result ?? const {};
    final pending = [for (final s in (r['ssh_pending'] as List?) ?? const []) '$s'];
    final records = (r['records'] as List?)?.length ?? 0;
    final kept = (r['kept'] as List?)?.length ?? 0;
    final dropped = (r['dropped'] as List?)?.length ?? 0;
    return Column(
      key: const Key('revoke.done'),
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
                        l.revokeDone(_name),
                        style: theme.textTheme.titleLarge?.copyWith(color: p.onGoodSoft),
                      ),
                    ),
                  ],
                ),
                if (r['not_delivered'] != true) ...[
                  const SizedBox(height: 8),
                  Text(
                    _discard ? l.revokeDoneDiscard('$kept', '$dropped') : l.revokeDoneKept('$records'),
                    key: const Key('revoke.counts'),
                    style: TextStyle(color: p.onGoodSoft),
                  ),
                ],
              ],
            ),
          ),
        ),
        if (r['not_delivered'] == true) ...[
          const SizedBox(height: 12),
          NoteCard(icon: Icons.cloud_off_outlined, tone: Tone.warn, text: l.revokeNotDelivered),
        ],
        if (pending.isNotEmpty) ...[
          const SizedBox(height: 12),
          NoteCard(
            key: const Key('revoke.sshPending'),
            icon: Icons.key_outlined,
            tone: Tone.warn,
            text: l.revokeSshPending(pending.join(', ')),
          ),
        ],
        SectionTitle(l.revokeNextTitle),
        NoteCard(icon: Icons.lock_outline, text: l.revokeNextLocked),
        const SizedBox(height: 8),
        NoteCard(icon: Icons.lock_open_outlined, text: l.revokeNextUnlocked),
        const SizedBox(height: 24),
        FilledButton(key: const Key('revoke.close'), onPressed: () => Navigator.pop(context), child: Text(l.done)),
      ],
    );
  }
}
