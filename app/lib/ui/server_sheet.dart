import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../state/app_controller.dart';
import 'common.dart';
import 'theme.dart';

/// Opens the server choice sheet (docs/M3.md, 6.5): "Automatic" first,
/// then the profile's servers with the result of a check that starts when
/// the sheet opens (short tunnels of their own: the VPN is not touched).
/// Picking an item sets the mode and closes the sheet.
Future<void> showServerSheet(BuildContext context) {
  final p = KvnTokens.of(context).palette;
  final dark = Theme.of(context).brightness == Brightness.dark;
  return showModalBottomSheet<void>(
    context: context,
    useSafeArea: true,
    isScrollControlled: true,
    backgroundColor: dark ? p.raised : p.card,
    shape: const RoundedRectangleBorder(borderRadius: BorderRadius.vertical(top: Radius.circular(kvnCardRadius))),
    builder: (_) => const ServerSheet(),
  );
}

class ServerSheet extends StatefulWidget {
  const ServerSheet({super.key});

  @override
  State<ServerSheet> createState() => _ServerSheetState();
}

class _ServerSheetState extends State<ServerSheet> {
  bool _checking = true;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _probe());
  }

  Future<void> _probe() async {
    try {
      await AppScope.read(context).probeServers();
    } catch (_) {
      // The list shows what is known; nothing to add.
    } finally {
      if (mounted) setState(() => _checking = false);
    }
  }

  Future<void> _pick(String id) async {
    final app = AppScope.read(context);
    Navigator.of(context).pop();
    try {
      await app.selectServer(id);
    } catch (_) {
      // The connection screen shows the state that results.
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final app = AppScope.of(context);
    final list = app.servers;
    final running = app.vpn.state == 'running';
    final current = running ? (app.vpn.server?.id ?? '') : '';
    final pinned = running && app.vpn.server?.pinned == true ? app.vpn.server!.id : list.pinned;
    return SafeArea(
      top: false,
      child: SingleChildScrollView(
        padding: const EdgeInsets.fromLTRB(8, 8, 8, 16),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Center(
              child: Container(
                width: 36,
                height: 4,
                decoration: BoxDecoration(
                  color: p.outline.withValues(alpha: 0.5),
                  borderRadius: BorderRadius.circular(2),
                ),
              ),
            ),
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 16, 16, 2),
              child: Text(l.serversTitle, style: theme.textTheme.titleLarge),
            ),
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 0, 16, 2),
              child: SizedBox(
                height: 16,
                child: _checking
                    ? Text(
                        l.serversChecking,
                        key: const Key('servers.checking'),
                        style: theme.textTheme.bodySmall?.copyWith(color: p.muted),
                      )
                    : null,
              ),
            ),
            _Item(
              key: const Key('servers.auto'),
              selected: pinned.isEmpty,
              title: l.serverAuto,
              subtitle: l.serversAutoText,
              onTap: () => _pick(''),
            ),
            const Divider(indent: 16, endIndent: 16),
            for (final s in list.servers)
              _Item(
                key: Key('servers.item.${s.id}'),
                selected: pinned == s.id,
                title: s.name.isEmpty ? s.id : s.name,
                leading: _StateDot(state: s.state, key: Key('servers.dot.${s.id}.${s.state}')),
                trailing: _detail(context, s, s.id == current || (current.isEmpty && s.current)),
                onTap: () => _pick(s.id),
              ),
          ],
        ),
      ),
    );
  }

  /// "now" on the current server, then the latency or why there is none.
  Widget _detail(BuildContext context, ServerCandidate s, bool now) {
    final l = context.l;
    final p = KvnTokens.of(context).palette;
    final style = Theme.of(context).textTheme.bodySmall?.copyWith(color: p.muted);
    final what = switch (s.state) {
      'up' => l.serverLatency(s.latencyMs),
      'down' => l.serverNotAnswering,
      _ => l.serverNotChecked,
    };
    return Text(now ? '${l.serverNow} · $what' : what, style: style);
  }
}

/// One choice: a title (with an optional state dot before it), an optional
/// line under it, a detail on the right and a check mark when selected.
class _Item extends StatelessWidget {
  const _Item({
    super.key,
    required this.selected,
    required this.title,
    required this.onTap,
    this.subtitle,
    this.leading,
    this.trailing,
  });

  final bool selected;
  final String title;
  final String? subtitle;
  final Widget? leading;
  final Widget? trailing;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(kvnChipRadius),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        child: Row(
          children: [
            SizedBox(
              width: 24,
              child: selected ? Icon(Icons.check, size: 20, color: p.primary, semanticLabel: 'selected') : null,
            ),
            const SizedBox(width: 8),
            if (leading != null) ...[leading!, const SizedBox(width: 10)],
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(title, style: theme.textTheme.bodyLarge),
                  if (subtitle != null) ...[
                    const SizedBox(height: 2),
                    Text(subtitle!, style: theme.textTheme.bodySmall?.copyWith(color: p.muted)),
                  ],
                ],
              ),
            ),
            if (trailing != null) ...[const SizedBox(width: 12), trailing!],
          ],
        ),
      ),
    );
  }
}

/// The small dot of a server's check: answered (calm green), did not
/// answer (muted amber), not checked (grey).
class _StateDot extends StatelessWidget {
  const _StateDot({super.key, required this.state});

  final String state;

  @override
  Widget build(BuildContext context) {
    final p = KvnTokens.of(context).palette;
    final color = switch (state) {
      'up' => p.good,
      'down' => p.warn.withValues(alpha: 0.65),
      _ => p.outline,
    };
    return Container(
      width: 8,
      height: 8,
      decoration: BoxDecoration(color: color, shape: BoxShape.circle),
    );
  }
}
