import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../core/kvn_core.dart';
import '../core/models.dart';
import '../state/app_controller.dart';
import 'common.dart';
import 'format.dart';

final _linkPattern = RegExp(r'kvn://[^\s"<>]+');

/// The first kvn:// link in a text (a pasted message, a file, a QR).
String? extractInviteLink(String? text) => text == null ? null : _linkPattern.firstMatch(text)?.group(0);

/// Accepting an invite: paste, open a file (text or QR image), scan a QR
/// (Android) or a link opened by the system; then a confirmation with
/// what the link says; then registration on the node.
class AcceptInviteScreen extends StatefulWidget {
  const AcceptInviteScreen({super.key, this.initialLink});

  final String? initialLink;

  @override
  State<AcceptInviteScreen> createState() => _AcceptInviteScreenState();
}

class _AcceptInviteScreenState extends State<AcceptInviteScreen> {
  final _text = TextEditingController();
  String? _link;
  InviteInfo? _info;
  Object? _error;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    if (widget.initialLink != null) {
      _text.text = widget.initialLink!;
      WidgetsBinding.instance.addPostFrameCallback((_) => _inspect());
    }
  }

  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  Future<void> _inspect() async {
    final link = extractInviteLink(_text.text);
    if (link == null) {
      setState(() => _error = CoreException('invite_invalid', ''));
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final r = await AppScope.read(context).core.call('profile.inspect', {'link': link});
      setState(() {
        _link = link;
        _info = InviteInfo.fromJson(r);
      });
    } catch (e) {
      setState(() => _error = e);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _accept() async {
    final app = AppScope.read(context);
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final r = await app.core.call('profile.accept', {'link': _link});
      app.setProfile(ProfileState.fromJson(r));
      if (!mounted) return;
      showMessage(context, context.l.inviteAccepted);
      Navigator.of(context).popUntil((route) => route.isFirst);
    } catch (e) {
      if (mounted) setState(() => _error = e);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _paste() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final link = extractInviteLink(data?.text);
    if (!mounted) return;
    if (link == null) {
      showMessage(context, context.l.inviteClipboardEmpty);
      return;
    }
    _text.text = link;
    await _inspect();
  }

  Future<void> _openFile() async {
    final l = context.l;
    final picked = await AppScope.read(context).platform.pickFile();
    if (picked == null || !mounted) return;
    final link = extractInviteLink(picked.text);
    if (link == null) {
      showMessage(context, switch (picked.kind) {
        'image' => l.inviteNoQrInImage,
        'too_large' => l.inviteFileTooLarge,
        _ => l.inviteNoLinkInFile,
      });
      return;
    }
    _text.text = link;
    await _inspect();
  }

  Future<void> _scan() async {
    final l = context.l;
    final text = await AppScope.read(context).platform.scanQr(l.inviteScanPrompt);
    if (text == null || !mounted) return;
    final link = extractInviteLink(text);
    if (link == null) {
      showMessage(context, l.inviteNoLinkInQr);
      return;
    }
    _text.text = link;
    await _inspect();
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return Scaffold(
      appBar: AppBar(title: Text(l.inviteTitle)),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Constrained(maxWidth: 560, child: _info == null ? _inputView(context) : _confirmView(context, _info!)),
        ),
      ),
    );
  }

  Widget _inputView(BuildContext context) {
    final l = context.l;
    final canScan = AppScope.of(context).info?.canScanQr == true;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(l.inviteIntro, style: Theme.of(context).textTheme.bodyLarge),
        const SizedBox(height: 24),
        TextField(
          key: const Key('invite.link'),
          controller: _text,
          minLines: 2,
          maxLines: 4,
          autocorrect: false,
          enableSuggestions: false,
          keyboardType: TextInputType.url,
          decoration: InputDecoration(labelText: l.inviteLinkLabel, hintText: 'kvn://i/…'),
          onSubmitted: (_) => _inspect(),
        ),
        const SizedBox(height: 12),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            OutlinedButton.icon(
              onPressed: _busy ? null : _paste,
              icon: const Icon(Icons.content_paste),
              label: Text(l.invitePaste),
            ),
            OutlinedButton.icon(
              onPressed: _busy ? null : _openFile,
              icon: const Icon(Icons.file_open_outlined),
              label: Text(l.inviteOpenFile),
            ),
            if (canScan)
              OutlinedButton.icon(
                onPressed: _busy ? null : _scan,
                icon: const Icon(Icons.qr_code_scanner),
                label: Text(l.inviteScanQr),
              ),
          ],
        ),
        if (_error != null) ...[const SizedBox(height: 16), InlineError(error: _error!)],
        const SizedBox(height: 24),
        FilledButton(
          key: const Key('invite.continue'),
          onPressed: _busy ? null : _inspect,
          child: _busy ? const ButtonSpinner() : Text(l.continueAction),
        ),
      ],
    );
  }

  Widget _confirmView(BuildContext context, InviteInfo info) {
    final l = context.l;
    final theme = Theme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const IconBadge(icon: Icons.mark_email_read_outlined, size: 80),
        const SizedBox(height: 16),
        Text(l.inviteConfirmTitle, style: theme.textTheme.headlineSmall, textAlign: TextAlign.center),
        const SizedBox(height: 8),
        Text(l.inviteConfirmText, style: theme.textTheme.bodyLarge, textAlign: TextAlign.center),
        const SizedBox(height: 24),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              children: [
                InfoRow(label: l.inviteServers, value: info.nodes.join('\n')),
                if (info.expiresAt != null)
                  InfoRow(
                    label: info.expired ? l.inviteExpiredAt : l.inviteValidUntil,
                    value: formatDateTime(l, info.expiresAt!),
                  ),
              ],
            ),
          ),
        ),
        if (info.expired) ...[const SizedBox(height: 16), InlineError(error: CoreException('invite_expired', ''))],
        if (_error != null) ...[const SizedBox(height: 16), InlineError(error: _error!)],
        const SizedBox(height: 24),
        if (_busy) ...[
          const LinearProgressIndicator(),
          const SizedBox(height: 8),
          Text(l.inviteAccepting, textAlign: TextAlign.center),
          const SizedBox(height: 16),
        ],
        FilledButton(
          key: const Key('invite.accept'),
          onPressed: _busy || info.expired ? null : _accept,
          child: Text(l.inviteAccept),
        ),
        const SizedBox(height: 8),
        TextButton(
          onPressed: _busy
              ? null
              : () => setState(() {
                  _info = null;
                  _error = null;
                }),
          child: Text(l.inviteOtherLink),
        ),
      ],
    );
  }
}
