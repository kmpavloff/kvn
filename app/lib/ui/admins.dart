import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../state/app_controller.dart';
import 'admin_common.dart';
import 'admin_pair.dart';
import 'admin_revoke.dart';
import 'common.dart';
import 'format.dart';
import 'takeover.dart';
import 'theme.dart';

class _AdminsData {
  _AdminsData(this.admins, this.pairings);

  final List<AdminKeyInfo> admins;
  final List<Pairing> pairings;
}

/// The network's admin devices (admin.list, docs/ADMINS.md, section 8):
/// name, platform, role (main device, co-owner, helper), fingerprint, this
/// device, revoked. The main device adds a device (admin.pair), sees and
/// cancels its waiting invitations (admin.pairings, admin.pair_cancel),
/// renames (admin.rename) and revokes (admin.revoke, with the plan of what
/// stays). A co-owner may become the main device (cluster.takeover); a
/// helper is told what a lost main device means for it.
class AdminsScreen extends StatefulWidget {
  const AdminsScreen({super.key});

  @override
  State<AdminsScreen> createState() => _AdminsScreenState();
}

class _AdminsScreenState extends State<AdminsScreen> with Loading<AdminsScreen, _AdminsData> {
  @override
  Future<_AdminsData> load() async {
    final app = AppScope.read(context);
    final list = AdminKeyInfo.listFromJson(await app.core.call('admin.list'));
    final pairings = app.cluster?.root == true
        ? Pairing.listFrom(await app.core.call('admin.pairings'))
        : const <Pairing>[];
    // The root first (the core lists it first), revoked keys last.
    return _AdminsData([...list.where((a) => !a.revoked), ...list.where((a) => a.revoked)], pairings);
  }

  Future<void> _add() async {
    await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const AddAdminDeviceScreen()));
    await reload();
  }

  Future<void> _answer() async {
    await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const AdminAnswerScreen()));
    await reload();
  }

  Future<void> _revoke(AdminKeyInfo a) async {
    await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => RevokeAdminScreen(admin: a)));
    await reload();
  }

  Future<void> _rename(AdminKeyInfo a) async {
    final l = context.l;
    final app = AppScope.read(context);
    final name = await _askName(context, a.name);
    if (name == null || name == a.name || !mounted) return;
    final r = await runBusy(context, () => app.core.call('admin.rename', {'key': a.id, 'name': name}));
    if (r == null || !mounted) return;
    showMessage(context, l.adminRenamed);
    await reload();
  }

  Future<void> _cancelPairing(Pairing p) async {
    final l = context.l;
    final ok = await confirm(
      context,
      title: l.pairingCancelTitle,
      text: l.pairingCancelText,
      action: l.pairingCancelAction,
      destructive: true,
    );
    if (!ok || !mounted) return;
    final app = AppScope.read(context);
    final r = await runBusy(context, () => app.core.call('admin.pair_cancel', {'pairing_id': p.pairingId}));
    if (r != null) await reload();
  }

  Future<void> _leave() async {
    final l = context.l;
    final ok = await confirm(
      context,
      title: l.leaveTitle,
      text: l.leaveText,
      action: l.leaveAction,
      destructive: true,
    );
    if (!ok || !mounted) return;
    final app = AppScope.read(context);
    await runBusy(context, () => app.forgetAdminRole());
    if (mounted) Navigator.of(context).popUntil((r) => r.isFirst);
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final app = AppScope.of(context);
    final role = myRole(app);
    final root = role == AdminRole.main;
    return Scaffold(
      appBar: AppBar(
        title: NetworkTitle(title: l.adminsTitle),
        actions: [IconButton(tooltip: l.refresh, onPressed: loading ? null : reload, icon: const Icon(Icons.refresh))],
      ),
      body: SafeArea(
        child: loaded(context, (d) {
          return RefreshIndicator(
            onRefresh: reload,
            child: ListView(
              padding: const EdgeInsets.all(16),
              children: [
                Constrained(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      if (app.adminAccessLost) ...[const LostAccessCard(), const SizedBox(height: 16)],
                      Text(l.adminsIntro, style: theme.textTheme.bodyMedium?.copyWith(color: p.muted)),
                      const SizedBox(height: 16),
                      Card(
                        margin: EdgeInsets.zero,
                        child: Column(
                          children: [
                            for (final (i, a) in d.admins.indexed) ...[
                              if (i > 0) Divider(height: 1, indent: 16, endIndent: 16, color: p.hairline),
                              _AdminTile(
                                admin: a,
                                onRename: root && !a.revoked ? () => _rename(a) : null,
                                onRevoke: root && !a.root && !a.revoked && !a.self ? () => _revoke(a) : null,
                              ),
                            ],
                          ],
                        ),
                      ),
                      if (d.pairings.isNotEmpty) ...[
                        SectionTitle(l.pairingsTitle),
                        Card(
                          margin: EdgeInsets.zero,
                          child: Column(
                            children: [
                              for (final pr in d.pairings)
                                ListTile(
                                  key: Key('pairing.${pr.pairingId}'),
                                  leading: const Icon(Icons.schedule),
                                  title: Text(
                                    pr.name.isNotEmpty
                                        ? l.pairingFor(pr.name, pr.ssh ? l.adminRoleCoOwner : l.adminRoleHelper)
                                        : (pr.ssh ? l.adminRoleCoOwner : l.adminRoleHelper),
                                  ),
                                  subtitle: pr.expiresAt == null
                                      ? null
                                      : Text(l.pairingValidUntil(formatDateTime(l, pr.expiresAt!))),
                                  trailing: TextButton(
                                    key: Key('pairing.cancel.${pr.pairingId}'),
                                    onPressed: () => _cancelPairing(pr),
                                    child: Text(l.cancel),
                                  ),
                                ),
                            ],
                          ),
                        ),
                        const SizedBox(height: 8),
                        Align(
                          alignment: Alignment.centerLeft,
                          child: TextButton.icon(
                            key: const Key('admins.answer'),
                            onPressed: _answer,
                            icon: const Icon(Icons.qr_code_scanner),
                            label: Text(l.adminsAcceptAnswer),
                          ),
                        ),
                      ],
                      const SizedBox(height: 24),
                      if (root)
                        FilledButton.icon(
                          key: const Key('admins.add'),
                          onPressed: _add,
                          icon: const Icon(Icons.add_moderator_outlined),
                          label: Text(l.adminsAdd),
                        ),
                      if (role == AdminRole.coOwner) ...[
                        Text(l.adminsCoOwnerNote, style: theme.textTheme.bodySmall?.copyWith(color: p.muted)),
                        Align(
                          alignment: Alignment.centerLeft,
                          child: TextButton(
                            key: const Key('admins.takeover'),
                            onPressed: () => Navigator.push(
                              context,
                              MaterialPageRoute<void>(builder: (_) => const TakeoverScreen()),
                            ),
                            child: Text(l.adminsMainLost),
                          ),
                        ),
                      ],
                      if (role == AdminRole.helper)
                        Row(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Icon(Icons.info_outline, size: 18, color: p.muted),
                            const SizedBox(width: 8),
                            Expanded(
                              child: Text(
                                l.adminsHelperNote,
                                key: const Key('admins.helperNote'),
                                style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
                              ),
                            ),
                          ],
                        ),
                      if (!root) ...[
                        const SizedBox(height: 16),
                        Align(
                          alignment: Alignment.centerLeft,
                          child: TextButton(
                            key: const Key('admins.leave'),
                            style: TextButton.styleFrom(foregroundColor: theme.colorScheme.error),
                            onPressed: _leave,
                            child: Text(l.leaveAction),
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
              ],
            ),
          );
        }),
      ),
    );
  }
}

/// Asks for a new name of an admin device.
Future<String?> _askName(BuildContext context, String current) =>
    showDialog<String>(context: context, builder: (_) => _RenameDialog(current: current));

class _RenameDialog extends StatefulWidget {
  const _RenameDialog({required this.current});

  final String current;

  @override
  State<_RenameDialog> createState() => _RenameDialogState();
}

class _RenameDialogState extends State<_RenameDialog> {
  late final _name = TextEditingController(text: widget.current);

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  void _save() {
    final v = _name.text.trim();
    Navigator.pop(context, v.isEmpty ? null : v);
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return AlertDialog(
      title: Text(l.adminRenameTitle),
      content: TextField(
        key: const Key('admin.renameField'),
        controller: _name,
        autofocus: true,
        maxLength: 32,
        textCapitalization: TextCapitalization.sentences,
        decoration: InputDecoration(labelText: l.adminDeviceName),
        onSubmitted: (_) => _save(),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: Text(l.cancel)),
        FilledButton(key: const Key('admin.renameSave'), onPressed: _save, child: Text(l.save)),
      ],
    );
  }
}

class _AdminTile extends StatelessWidget {
  const _AdminTile({required this.admin, this.onRename, this.onRevoke});

  final AdminKeyInfo admin;
  final VoidCallback? onRename;
  final VoidCallback? onRevoke;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final a = admin;
    final muted = a.revoked;
    final title = a.name.isNotEmpty ? a.name : l.adminUnnamed;
    // A revoked key has no role any more.
    final sub = [
      if (!a.revoked) roleName(l, a.role),
      if (a.platform.isNotEmpty) platformName(l, a.platform),
    ].join(' · ');
    return Padding(
      key: Key('admin.${a.id}'),
      padding: const EdgeInsets.fromLTRB(16, 12, 8, 12),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 2),
            child: Icon(
              a.revoked ? Icons.block : platformIcon(a.platform),
              color: muted ? p.muted : p.primary,
            ),
          ),
          const SizedBox(width: 16),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(title, style: theme.textTheme.titleSmall?.copyWith(color: muted ? p.muted : null)),
                const SizedBox(height: 2),
                Text(sub, key: Key('admin.${a.id}.role'), style: theme.textTheme.bodySmall?.copyWith(color: p.muted)),
                const SizedBox(height: 2),
                SelectableText(
                  a.printable,
                  style: theme.textTheme.bodySmall?.copyWith(fontFamily: 'monospace', color: p.muted),
                ),
                if (a.self || a.revoked) ...[
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 8,
                    runSpacing: 4,
                    children: [
                      if (a.self) StatusChip(label: l.adminThisDevice, tone: Tone.good),
                      if (a.revoked) StatusChip(label: l.adminRevoked, tone: Tone.bad),
                    ],
                  ),
                ],
              ],
            ),
          ),
          if (onRename != null)
            IconButton(
              key: Key('admin.rename.${a.id}'),
              tooltip: l.adminRename,
              onPressed: onRename,
              icon: const Icon(Icons.edit_outlined),
            ),
          if (onRevoke != null)
            TextButton(
              key: Key('admin.revoke.${a.id}'),
              style: TextButton.styleFrom(foregroundColor: theme.colorScheme.error),
              onPressed: onRevoke,
              child: Text(l.adminRevoke),
            ),
        ],
      ),
    );
  }
}
