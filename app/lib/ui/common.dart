import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../core/kvn_core.dart';
import '../l10n/app_localizations.dart';
import 'messages.dart';
import 'theme.dart';

extension L10nContext on BuildContext {
  AppLocalizations get l => AppLocalizations.of(this);
}

/// Loads data for a screen and keeps the last result, the error and a
/// loading flag; [reload] reruns [load].
mixin Loading<W extends StatefulWidget, T> on State<W> {
  T? data;
  Object? error;
  bool loading = false;

  Future<T> load();

  @override
  void initState() {
    super.initState();
    reload();
  }

  Future<void> reload() async {
    setState(() => loading = true);
    try {
      final d = await load();
      if (!mounted) return;
      setState(() {
        data = d;
        error = null;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => error = e);
    } finally {
      if (mounted) setState(() => loading = false);
    }
  }

  /// A spinner on first load, an error panel if nothing could be loaded,
  /// else [builder] (with a banner if a later reload failed).
  Widget loaded(BuildContext context, Widget Function(T data) builder) {
    final d = data;
    if (d == null) {
      if (error != null) {
        return Center(
          child: SingleChildScrollView(child: ErrorPanel(error: error!, onRetry: reload)),
        );
      }
      return const Center(child: CircularProgressIndicator());
    }
    if (error == null) return builder(d);
    return Column(
      children: [
        ErrorBanner(error: error!, onRetry: reload),
        Expanded(child: builder(d)),
      ],
    );
  }
}

/// A full error message with optional details and a retry button.
class ErrorPanel extends StatelessWidget {
  const ErrorPanel({super.key, required this.error, this.onRetry, this.title});

  final Object error;
  final VoidCallback? onRetry;
  final String? title;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    return ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 520),
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.error_outline, size: 48, color: theme.colorScheme.error),
            const SizedBox(height: 16),
            Text(title ?? l.somethingWentWrong, style: theme.textTheme.titleMedium, textAlign: TextAlign.center),
            const SizedBox(height: 8),
            Text(errorText(l, error), textAlign: TextAlign.center),
            ErrorDetails(error: error),
            if (onRetry != null) ...[
              const SizedBox(height: 16),
              FilledButton.tonal(onPressed: onRetry, child: Text(l.retry)),
            ],
          ],
        ),
      ),
    );
  }
}

/// The core's technical message, folded away.
class ErrorDetails extends StatelessWidget {
  const ErrorDetails({super.key, required this.error});

  final Object error;

  @override
  Widget build(BuildContext context) {
    final e = error;
    final detail = e is CoreException ? e.message : '';
    if (detail.isEmpty) return const SizedBox.shrink();
    return Theme(
      data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
      child: ExpansionTile(
        tilePadding: EdgeInsets.zero,
        title: Text(context.l.details, style: Theme.of(context).textTheme.bodySmall),
        children: [
          SelectableText(detail, style: Theme.of(context).textTheme.bodySmall?.copyWith(fontFamily: 'monospace')),
        ],
      ),
    );
  }
}

/// A one-line error above content that is still shown.
class ErrorBanner extends StatelessWidget {
  const ErrorBanner({super.key, required this.error, this.onRetry});

  final Object error;
  final VoidCallback? onRetry;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Material(
      color: scheme.errorContainer,
      child: ListTile(
        leading: Icon(Icons.warning_amber, color: scheme.onErrorContainer),
        title: Text(errorText(context.l, error), style: TextStyle(color: scheme.onErrorContainer)),
        trailing: onRetry == null ? null : TextButton(onPressed: onRetry, child: Text(context.l.retry)),
      ),
    );
  }
}

/// An empty list: icon, a sentence or two, an optional action.
class EmptyState extends StatelessWidget {
  const EmptyState({super.key, required this.icon, required this.title, required this.text, this.action});

  final IconData icon;
  final String title;
  final String text;
  final Widget? action;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(32),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              IconBadge(icon: icon, size: 88),
              const SizedBox(height: 16),
              Text(title, style: theme.textTheme.titleLarge, textAlign: TextAlign.center),
              const SizedBox(height: 8),
              Text(text, style: theme.textTheme.bodyMedium, textAlign: TextAlign.center),
              if (action != null) ...[const SizedBox(height: 24), action!],
            ],
          ),
        ),
      ),
    );
  }
}

/// Content of limited width, centered on wide windows.
class Constrained extends StatelessWidget {
  const Constrained({super.key, required this.child, this.maxWidth = 720});

  final Widget child;
  final double maxWidth;

  @override
  Widget build(BuildContext context) => Align(
    alignment: Alignment.topCenter,
    child: ConstrainedBox(
      constraints: BoxConstraints(maxWidth: maxWidth),
      child: child,
    ),
  );
}

/// A small colored label.
class StatusChip extends StatelessWidget {
  const StatusChip({super.key, required this.label, required this.tone});

  final String label;
  final Tone tone;

  @override
  Widget build(BuildContext context) {
    final (bg, fg) = tone.colors(context);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
      decoration: BoxDecoration(color: bg, borderRadius: BorderRadius.circular(kvnChipRadius)),
      child: Text(label, style: Theme.of(context).textTheme.labelMedium?.copyWith(color: fg)),
    );
  }
}

enum Tone {
  good,
  warn,
  bad,
  neutral;

  /// Background and foreground of a label or panel in this tone.
  (Color, Color) colors(BuildContext context) {
    final p = KvnTokens.of(context).palette;
    return switch (this) {
      Tone.good => (p.goodSoft, p.onGoodSoft),
      Tone.warn => (p.warnSoft, p.onWarnSoft),
      Tone.bad => (p.badSoft, p.onBadSoft),
      Tone.neutral => (p.neutralSoft, p.onNeutralSoft),
    };
  }
}

Tone clientTone(String status) => switch (status) {
  'active' => Tone.good,
  'paused' => Tone.warn,
  _ => Tone.bad,
};

/// Asks to confirm an action; [destructive] colors the button as danger.
Future<bool> confirm(
  BuildContext context, {
  required String title,
  required String text,
  required String action,
  bool destructive = false,
}) async {
  final scheme = Theme.of(context).colorScheme;
  final ok = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Text(title),
      content: Text(text),
      actions: [
        TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(ctx.l.cancel)),
        FilledButton(
          style: destructive
              ? FilledButton.styleFrom(backgroundColor: scheme.error, foregroundColor: scheme.onError)
              : null,
          onPressed: () => Navigator.pop(ctx, true),
          child: Text(action),
        ),
      ],
    ),
  );
  return ok == true;
}

void showMessage(BuildContext context, String text) {
  ScaffoldMessenger.of(context)
    ..hideCurrentSnackBar()
    ..showSnackBar(SnackBar(content: Text(text), behavior: SnackBarBehavior.floating));
}

void showError(BuildContext context, Object error) => showMessage(context, errorText(context.l, error));

/// Runs an action with a blocking progress indicator; reports errors as
/// a snackbar. Returns the result or null.
Future<T?> runBusy<T>(BuildContext context, Future<T> Function() action) async {
  final nav = Navigator.of(context, rootNavigator: true);
  showDialog<void>(
    context: context,
    barrierDismissible: false,
    builder: (_) => const PopScope(canPop: false, child: Center(child: CircularProgressIndicator())),
  );
  try {
    return await action();
  } catch (e) {
    if (context.mounted) showError(context, e);
    return null;
  } finally {
    nav.pop();
  }
}

Future<void> copyText(BuildContext context, String text) async {
  await Clipboard.setData(ClipboardData(text: text));
  if (context.mounted) showMessage(context, context.l.copied);
}

/// A label and a value in a card.
class InfoRow extends StatelessWidget {
  const InfoRow({super.key, required this.label, required this.value, this.mono = false});

  final String label;
  final String value;
  final bool mono;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final labelText = Text(
      label,
      style: theme.textTheme.bodyMedium?.copyWith(color: theme.colorScheme.onSurfaceVariant),
    );
    final valueText = SelectableText(
      value,
      style: mono ? theme.textTheme.bodyMedium?.copyWith(fontFamily: 'monospace') : theme.textTheme.bodyMedium,
    );
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 6),
      child: LayoutBuilder(
        builder: (context, c) {
          // Phones: the label above the value; wider: side by side.
          if (c.maxWidth < 440) {
            return SizedBox(
              width: double.infinity,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [labelText, const SizedBox(height: 2), valueText],
              ),
            );
          }
          return Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              SizedBox(width: 190, child: labelText),
              Expanded(child: valueText),
            ],
          );
        },
      ),
    );
  }
}

class SectionTitle extends StatelessWidget {
  const SectionTitle(this.text, {super.key});

  final String text;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.fromLTRB(16, 24, 16, 8),
    child: Text(
      text,
      style: Theme.of(context).textTheme.titleSmall?.copyWith(color: Theme.of(context).colorScheme.primary),
    ),
  );
}

/// An error inside a form or flow; [text] replaces the general sentence
/// for the error's code where the screen can say more.
class InlineError extends StatelessWidget {
  const InlineError({super.key, required this.error, this.text});

  final Object error;
  final String? text;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Card(
      color: scheme.errorContainer,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(Icons.error_outline, color: scheme.onErrorContainer),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(text ?? errorText(context.l, error), style: TextStyle(color: scheme.onErrorContainer)),
                  ErrorDetails(error: error),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// A small spinner inside a button.
class ButtonSpinner extends StatelessWidget {
  const ButtonSpinner({super.key});

  @override
  Widget build(BuildContext context) =>
      const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2));
}

/// An icon in a soft accent disc: the emblem of a screen or a state.
class IconBadge extends StatelessWidget {
  const IconBadge({super.key, required this.icon, this.size = 56, this.background, this.foreground});

  final IconData icon;
  final double size;
  final Color? background;
  final Color? foreground;

  @override
  Widget build(BuildContext context) {
    final p = KvnTokens.of(context).palette;
    return Center(
      child: Container(
        width: size,
        height: size,
        decoration: BoxDecoration(color: background ?? p.accentSoft, shape: BoxShape.circle),
        child: Icon(icon, size: size * 0.5, color: foreground ?? p.onAccentSoft),
      ),
    );
  }
}

/// Says which stored data the core cannot read (`storage_corrupt`) and
/// the way out: recovery for the admin's data, a new invite for the
/// profile. Nothing when all data reads.
class DataDamagedNotice extends StatelessWidget {
  const DataDamagedNotice({super.key, required this.admin, required this.profile});

  final bool admin;
  final bool profile;

  @override
  Widget build(BuildContext context) {
    if (!admin && !profile) return const SizedBox.shrink();
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    return Card(
      key: const Key('data.damaged'),
      color: p.warnSoft,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(Icons.warning_amber, color: p.warn),
                const SizedBox(width: 12),
                Expanded(child: Text(l.dataDamagedTitle, style: theme.textTheme.titleMedium)),
              ],
            ),
            if (admin) ...[const SizedBox(height: 8), Text(l.dataDamagedAdmin, key: const Key('data.damaged.admin'))],
            if (profile) ...[
              const SizedBox(height: 8),
              Text(l.dataDamagedProfile, key: const Key('data.damaged.profile')),
            ],
          ],
        ),
      ),
    );
  }
}
