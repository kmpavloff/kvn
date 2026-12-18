import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../l10n/app_localizations.dart';
import '../state/app_controller.dart';
import 'accept_invite.dart';
import 'common.dart';
import 'networks.dart';
import 'theme.dart';

// Pieces shared by the screens of the second admin device (docs/ADMINS.md,
// section 8): links of both kinds, fingerprints, roles, the lost role.

/// `kvn://a/`: an admin invitation (the main device made it).
bool isAdminInvite(String link) => link.startsWith('kvn://a/');

/// `kvn://r/`: a new admin device's answer (for the main device).
bool isAdminRequest(String link) => link.startsWith('kvn://r/');

IconData platformIcon(String platform) => switch (platform) {
  'android' => Icons.phone_android,
  'macos' => Icons.laptop_mac,
  'cli' => Icons.terminal,
  _ => Icons.devices_other,
};

String platformName(AppLocalizations l, String platform) => switch (platform) {
  'android' => 'Android',
  'macos' => 'macOS',
  'cli' => l.platformCli,
  _ => platform,
};

String roleName(AppLocalizations l, AdminRole r) => switch (r) {
  AdminRole.main => l.adminRoleMain,
  AdminRole.coOwner => l.adminRoleCoOwner,
  AdminRole.helper => l.adminRoleHelper,
};

/// The role of this app in its network, for settings and titles.
AdminRole? myRole(AppController app) {
  final c = app.cluster;
  if (c == null || !c.initialized) return null;
  if (c.root) return AdminRole.main;
  return c.ssh ? AdminRole.coOwner : AdminRole.helper;
}

/// A key's fingerprint, large and selectable: people compare it between
/// two screens or read it aloud.
class FingerprintBox extends StatelessWidget {
  const FingerprintBox({super.key, required this.fingerprint, this.label});

  final String fingerprint;
  final String? label;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    return Card(
      margin: EdgeInsets.zero,
      color: p.accentSoft,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 20),
        child: Column(
          children: [
            Text(
              label ?? context.l.adminFingerprint,
              style: theme.textTheme.labelLarge?.copyWith(color: p.onAccentSoft),
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 8),
            SelectableText(
              fingerprint,
              key: const Key('fingerprint'),
              textAlign: TextAlign.center,
              style: theme.textTheme.headlineSmall?.copyWith(
                fontFamily: 'monospace',
                letterSpacing: 1.5,
                color: p.onAccentSoft,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Copy and share of a link (an invitation or an answer); the QR is
/// shown by the screen.
class LinkActions extends StatelessWidget {
  const LinkActions({super.key, required this.link, required this.shareText, required this.keyPrefix});

  final String link;
  final String shareText;
  final String keyPrefix;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final platform = AppScope.read(context).platform;
    return Row(
      children: [
        Expanded(
          child: OutlinedButton.icon(
            key: Key('$keyPrefix.copy'),
            onPressed: () => copyText(context, link),
            icon: const Icon(Icons.copy),
            label: Text(l.copy),
          ),
        ),
        const SizedBox(width: 12),
        Expanded(
          child: FilledButton.tonalIcon(
            key: Key('$keyPrefix.share'),
            onPressed: () => platform.shareText(shareText, title: l.share),
            icon: const Icon(Icons.share),
            label: Text(l.share),
          ),
        ),
      ],
    );
  }
}

/// The ways to bring a link into the app: paste, a file (text or a QR
/// picture), the camera (Android). Each returns the first kvn:// link or
/// null, saying why there is none.
class LinkSources {
  static Future<String?> paste(BuildContext context, {required String empty}) async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final link = extractInviteLink(data?.text);
    if (link == null && context.mounted) showMessage(context, empty);
    return link;
  }

  static Future<String?> file(BuildContext context) async {
    final l = context.l;
    final picked = await AppScope.read(context).platform.pickFile();
    if (picked == null || !context.mounted) return null;
    final link = extractInviteLink(picked.text);
    if (link == null) {
      showMessage(context, switch (picked.kind) {
        'image' => l.inviteNoQrInImage,
        'too_large' => l.inviteFileTooLarge,
        _ => l.linkNoneInFile,
      });
    }
    return link;
  }

  static Future<String?> scan(BuildContext context, String prompt) async {
    final text = await AppScope.read(context).platform.scanQr(prompt);
    if (text == null || !context.mounted) return null;
    final link = extractInviteLink(text);
    if (link == null) showMessage(context, context.l.linkNoneInQr);
    return link;
  }
}

/// A link field with paste, file and camera buttons.
class LinkInput extends StatelessWidget {
  const LinkInput({
    super.key,
    required this.controller,
    required this.label,
    required this.hint,
    required this.scanPrompt,
    required this.pasteEmpty,
    required this.onLink,
    required this.busy,
    this.fieldKey = const Key('link.field'),
  });

  final TextEditingController controller;
  final String label;
  final String hint;
  final String scanPrompt;
  final String pasteEmpty;
  final ValueChanged<String> onLink;
  final bool busy;
  final Key fieldKey;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final canScan = AppScope.of(context).info?.canScanQr == true;
    void take(String? link) {
      if (link == null) return;
      controller.text = link;
      onLink(link);
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        TextField(
          key: fieldKey,
          controller: controller,
          minLines: 2,
          maxLines: 4,
          autocorrect: false,
          enableSuggestions: false,
          keyboardType: TextInputType.url,
          decoration: InputDecoration(labelText: label, hintText: hint),
          onSubmitted: (_) {
            final link = extractInviteLink(controller.text);
            if (link != null) onLink(link);
          },
        ),
        const SizedBox(height: 12),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            if (canScan)
              OutlinedButton.icon(
                key: const Key('link.scan'),
                onPressed: busy ? null : () async => take(await LinkSources.scan(context, scanPrompt)),
                icon: const Icon(Icons.qr_code_scanner),
                label: Text(l.inviteScanQr),
              ),
            OutlinedButton.icon(
              key: const Key('link.paste'),
              onPressed: busy ? null : () async => take(await LinkSources.paste(context, empty: pasteEmpty)),
              icon: const Icon(Icons.content_paste),
              label: Text(l.invitePaste),
            ),
            OutlinedButton.icon(
              key: const Key('link.file'),
              onPressed: busy ? null : () async => take(await LinkSources.file(context)),
              icon: const Icon(Icons.file_open_outlined),
              label: Text(l.inviteOpenFile),
            ),
          ],
        ),
      ],
    );
  }
}

/// A sentence with an icon, optionally on a soft tone.
class NoteCard extends StatelessWidget {
  const NoteCard({super.key, required this.icon, required this.text, this.title, this.tone, this.action});

  final IconData icon;
  final String text;
  final String? title;
  final Tone? tone;
  final Widget? action;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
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
            Icon(icon, color: fg ?? p.primary),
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
                  if (action != null) ...[const SizedBox(height: 8), action!],
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// The app bar title of an admin tab with the active network's name
/// under it: people are added to this network, servers serve it. With
/// [switcher] (and a core that manages several networks) the name opens
/// the sheet to switch, create or join another network. [name] fixes the
/// name (a progress screen names the network its operation started on).
class NetworkTitle extends StatelessWidget {
  const NetworkTitle({super.key, required this.title, this.name, this.switcher = true});

  final String title;
  final String? name;
  final bool switcher;

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    final active = app.activeManaged;
    final name =
        this.name ??
        switch (app.cluster?.name ?? '') {
          '' when active != null => managedName(context.l, active),
          final n => n,
        };
    if (name.isEmpty && !(switcher && app.networksSupported)) return Text(title);
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final canSwitch = switcher && app.networksSupported;
    final line = Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Flexible(
          child: Text(
            name.isEmpty ? context.l.networkUnnamed : context.l.networkOf(name),
            key: const Key('network.title'),
            overflow: TextOverflow.ellipsis,
            style: theme.textTheme.bodySmall?.copyWith(color: canSwitch ? p.primary : p.muted),
          ),
        ),
        if (canSwitch) Icon(Icons.arrow_drop_down, size: 18, color: p.primary),
      ],
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(title),
        if (canSwitch)
          InkWell(
            key: const Key('network.switch'),
            borderRadius: BorderRadius.circular(8),
            onTap: () => showNetworkSheet(context),
            child: Tooltip(message: context.l.networkSwitch, child: line),
          )
        else
          line,
      ],
    );
  }
}

/// "This device no longer manages the network": the servers refused its
/// key (`admin_key_refused`), or, with [maybe], none of them answers a
/// device that is not the main one (a network moved to a new key leaves
/// the old devices unanswered). The way out: forget the role here.
class LostAccessCard extends StatelessWidget {
  const LostAccessCard({super.key, this.maybe = false});

  final bool maybe;

  Future<void> _leave(BuildContext context) async {
    final l = context.l;
    final ok = await confirm(
      context,
      title: l.leaveTitle,
      text: l.leaveText,
      action: l.leaveAction,
      destructive: true,
    );
    if (!ok || !context.mounted) return;
    final app = AppScope.read(context);
    await runBusy(context, () => app.forgetAdminRole());
    if (context.mounted) Navigator.of(context).popUntil((r) => r.isFirst);
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return NoteCard(
      key: Key(maybe ? 'lostAccess.maybe' : 'lostAccess'),
      icon: maybe ? Icons.cloud_off_outlined : Icons.gpp_bad_outlined,
      tone: maybe ? Tone.warn : Tone.bad,
      title: maybe ? l.lostAccessMaybeTitle : l.lostAccessTitle,
      text: maybe ? l.lostAccessMaybeText : l.lostAccessText,
      action: TextButton(
        key: const Key('lostAccess.leave'),
        onPressed: () => _leave(context),
        child: Text(l.leaveAction),
      ),
    );
  }
}

/// Quiet lines about changes of this app another admin replaced
/// (`record.overwritten`), for the notes [test] picks.
class OverwriteNotes extends StatelessWidget {
  const OverwriteNotes({super.key, required this.test, this.padding = EdgeInsets.zero});

  final bool Function(OverwriteNote n) test;
  final EdgeInsets padding;

  @override
  Widget build(BuildContext context) {
    final notes = AppScope.of(context).overwritesWhere(test);
    if (notes.isEmpty) return const SizedBox.shrink();
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    return Padding(
      padding: padding,
      child: Column(
        key: const Key('overwrites'),
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          for (final n in notes.take(3))
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 2),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(Icons.history, size: 16, color: p.muted),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(overwriteText(l, n), style: theme.textTheme.bodySmall?.copyWith(color: p.muted)),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }
}

String overwriteText(AppLocalizations l, OverwriteNote n) {
  final who = n.byName.isNotEmpty ? n.byName : groupHex(n.by);
  final name = n.name.isNotEmpty ? n.name : n.id;
  final what = switch (n.kind) {
    'client' => l.overwriteKindClient(name),
    'policy' => l.overwriteKindPolicy(name),
    'device' => l.overwriteKindDevice(name),
    'node' => l.overwriteKindNode(name),
    'cluster' => l.overwriteKindCluster,
    _ => name,
  };
  return n.deleted ? l.overwriteDeleted(what, who) : l.overwriteChanged(what, who);
}
