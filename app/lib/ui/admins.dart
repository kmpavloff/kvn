import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../state/app_controller.dart';
import 'common.dart';
import 'theme.dart';

/// The cluster's admin keys (admin.list): the main administrator's (root)
/// key and the others, this device's marked; the main administrator
/// revokes the others (admin.revoke), with the choice to undo what the key
/// did (`discard`) explained. Handing control to a second device does not
/// exist yet (issue #11): the screen says how to restore control instead.
class AdminsScreen extends StatefulWidget {
  const AdminsScreen({super.key});

  @override
  State<AdminsScreen> createState() => _AdminsScreenState();
}

class _AdminsScreenState extends State<AdminsScreen> with Loading<AdminsScreen, List<AdminKeyInfo>> {
  @override
  Future<List<AdminKeyInfo>> load() async {
    final list = AdminKeyInfo.listFromJson(await AppScope.read(context).core.call('admin.list'));
    // The root first (the core lists it first), revoked keys last.
    return [...list.where((a) => !a.revoked), ...list.where((a) => a.revoked)];
  }

  Future<void> _revoke(AdminKeyInfo a) async {
    final l = context.l;
    final app = AppScope.read(context);
    final discard = await showAdminRevokeDialog(context, a.id);
    if (discard == null || !mounted) return;
    final r = await runBusy(context, () => app.core.call('admin.revoke', {'key': a.id, 'discard': discard}));
    if (r == null || !mounted) return;
    final n = '${(r['records'] as List?)?.length ?? 0}';
    showMessage(context, discard ? l.adminRevokedDiscarded(n) : l.adminRevokedKept(n));
    await reload();
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final root = AppScope.of(context).cluster?.root == true;
    return Scaffold(
      appBar: AppBar(title: Text(l.adminsTitle)),
      body: SafeArea(
        child: loaded(context, (list) {
          final revocable = list.where((a) => !a.root && !a.revoked && !a.self).isNotEmpty;
          return RefreshIndicator(
            onRefresh: reload,
            child: ListView(
              padding: const EdgeInsets.all(16),
              children: [
                Constrained(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Text(l.adminsIntro, style: theme.textTheme.bodyMedium?.copyWith(color: p.muted)),
                      const SizedBox(height: 16),
                      Card(
                        margin: EdgeInsets.zero,
                        child: Column(
                          children: [
                            for (final (i, a) in list.indexed) ...[
                              if (i > 0) Divider(height: 1, indent: 16, endIndent: 16, color: p.hairline),
                              _AdminTile(
                                admin: a,
                                onRevoke: root && !a.root && !a.revoked && !a.self ? () => _revoke(a) : null,
                              ),
                            ],
                          ],
                        ),
                      ),
                      if (!root && revocable) ...[
                        const SizedBox(height: 12),
                        Text(l.adminsOnlyRoot, style: theme.textTheme.bodySmall?.copyWith(color: p.muted)),
                      ],
                      const SizedBox(height: 24),
                      Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Icon(Icons.info_outline, size: 18, color: p.muted),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              l.adminsSecondDevice,
                              key: const Key('admins.secondDevice'),
                              style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
                            ),
                          ),
                        ],
                      ),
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

class _AdminTile extends StatelessWidget {
  const _AdminTile({required this.admin, this.onRevoke});

  final AdminKeyInfo admin;
  final VoidCallback? onRevoke;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final a = admin;
    final muted = a.revoked;
    return Padding(
      key: Key('admin.${a.id}'),
      padding: const EdgeInsets.fromLTRB(16, 12, 8, 12),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 2),
            child: Icon(
              a.revoked
                  ? Icons.block
                  : a.root
                  ? Icons.admin_panel_settings_outlined
                  : Icons.manage_accounts_outlined,
              color: muted ? p.muted : p.primary,
            ),
          ),
          const SizedBox(width: 16),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  a.root ? l.clusterRoleRoot : l.clusterRoleAdmin,
                  style: theme.textTheme.titleSmall?.copyWith(color: muted ? p.muted : null),
                ),
                const SizedBox(height: 2),
                SelectableText(
                  a.id,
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

/// Asks to confirm revoking an admin key, with the "device may be in the
/// wrong hands" choice (`discard`) explained. Returns null (cancelled) or
/// whether to discard what the key signed.
Future<bool?> showAdminRevokeDialog(BuildContext context, String id) {
  var discard = false;
  return showDialog<bool>(
    context: context,
    builder: (ctx) => StatefulBuilder(
      builder: (ctx, setInner) {
        final l = ctx.l;
        final theme = Theme.of(ctx);
        final p = KvnTokens.of(ctx).palette;
        return AlertDialog(
          key: const Key('admin.revokeDialog'),
          title: Text(l.adminRevokeTitle),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(l.adminRevokeText(id)),
                const SizedBox(height: 12),
                CheckboxListTile(
                  key: const Key('admin.revokeDiscard'),
                  contentPadding: EdgeInsets.zero,
                  controlAffinity: ListTileControlAffinity.leading,
                  isThreeLine: true,
                  value: discard,
                  onChanged: (v) => setInner(() => discard = v ?? false),
                  title: Text(l.adminRevokeDiscard),
                  subtitle: Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text(
                      l.adminRevokeDiscardText,
                      style: theme.textTheme.bodySmall?.copyWith(color: discard ? p.text : p.muted),
                    ),
                  ),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx), child: Text(l.cancel)),
            FilledButton(
              key: const Key('admin.revokeConfirm'),
              style: FilledButton.styleFrom(
                backgroundColor: theme.colorScheme.error,
                foregroundColor: theme.colorScheme.onError,
              ),
              onPressed: () => Navigator.pop(ctx, discard),
              child: Text(l.adminRevoke),
            ),
          ],
        );
      },
    ),
  );
}
