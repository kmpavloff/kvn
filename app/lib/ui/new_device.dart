import 'package:material_ui/material_ui.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../core/models.dart';
import '../state/app_controller.dart';
import 'common.dart';
import 'format.dart';
import 'theme.dart';

/// A new device of a client: our app with an invite (QR, share, copy)
/// or a static vless:// config for routers and other apps.
class NewDeviceScreen extends StatefulWidget {
  const NewDeviceScreen({super.key, required this.clientId, required this.clientName});

  final String clientId;
  final String clientName;

  @override
  State<NewDeviceScreen> createState() => _NewDeviceScreenState();
}

class _NewDeviceScreenState extends State<NewDeviceScreen> {
  final _name = TextEditingController();
  String _type = 'app';
  int _ttlHours = 72;
  Object? _error;
  bool _busy = false;

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  Future<void> _create() async {
    final core = AppScope.read(context).core;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final invite = _type == 'app';
      final r = await core.call('device.add', {
        'client': widget.clientId,
        if (_name.text.trim().isNotEmpty) 'name': _name.text.trim(),
        'type': _type,
        'invite': invite,
        if (invite) 'invite_ttl_sec': _ttlHours * 3600,
      });
      final d = AddedDevice.fromJson(r);
      if (!mounted) return;
      final next = d.invite != null
          ? InviteResultScreen(deviceName: d.name, invite: d.invite!, clientName: widget.clientName)
          : StaticLinksScreen(deviceName: d.name, links: d.links);
      Navigator.pushReplacement(context, MaterialPageRoute<void>(builder: (_) => next));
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
      appBar: AppBar(title: Text(l.deviceAddFor(widget.clientName))),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Constrained(
            maxWidth: 560,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                TextField(
                  key: const Key('device.name'),
                  controller: _name,
                  textCapitalization: TextCapitalization.sentences,
                  decoration: InputDecoration(labelText: l.deviceName, hintText: l.deviceNameHint),
                ),
                SectionTitle(l.deviceKind),
                RadioGroup<String>(
                  groupValue: _type,
                  onChanged: (v) => setState(() => _type = v ?? 'app'),
                  child: Column(
                    children: [
                      RadioListTile<String>(
                        key: const Key('device.type.app'),
                        value: 'app',
                        title: Text(l.deviceKindApp),
                        subtitle: Text(l.deviceKindAppText),
                      ),
                      RadioListTile<String>(
                        key: const Key('device.type.router'),
                        value: 'router',
                        title: Text(l.deviceKindRouter),
                        subtitle: Text(l.deviceKindRouterText),
                      ),
                      RadioListTile<String>(
                        key: const Key('device.type.other'),
                        value: 'third-party',
                        title: Text(l.deviceKindOther),
                        subtitle: Text(l.deviceKindOtherText),
                      ),
                    ],
                  ),
                ),
                if (_type == 'app') ...[
                  const SizedBox(height: 8),
                  DropdownButtonFormField<int>(
                    initialValue: _ttlHours,
                    decoration: InputDecoration(labelText: l.inviteTtl),
                    items: [
                      for (final h in const [24, 72, 168])
                        DropdownMenuItem(value: h, child: Text(l.durationDays(h ~/ 24))),
                    ],
                    onChanged: (v) => setState(() => _ttlHours = v ?? 72),
                  ),
                ],
                if (_error != null) ...[const SizedBox(height: 16), InlineError(error: _error!)],
                const SizedBox(height: 24),
                FilledButton(
                  key: const Key('device.create'),
                  onPressed: _busy ? null : _create,
                  child: _busy
                      ? const ButtonSpinner()
                      : Text(_type == 'app' ? l.deviceCreateInvite : l.deviceCreateConfig),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// A QR code on a white background (readable in dark mode too).
class QrBox extends StatelessWidget {
  const QrBox({super.key, required this.data, this.size = 260});

  final String data;
  final double size;

  @override
  Widget build(BuildContext context) => Center(
    child: Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(color: Colors.white, borderRadius: BorderRadius.circular(12)),
      child: QrImageView(
        data: data,
        size: size,
        backgroundColor: Colors.white,
        errorCorrectionLevel: QrErrorCorrectLevel.L,
        semanticsLabel: 'QR',
      ),
    ),
  );
}

/// An invite to hand over: QR, copy, share.
class InviteResultScreen extends StatelessWidget {
  const InviteResultScreen({super.key, required this.deviceName, required this.invite, this.clientName});

  final String deviceName;
  final InviteLink invite;
  final String? clientName;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final platform = AppScope.read(context).platform;
    return Scaffold(
      appBar: AppBar(title: Text(l.inviteReadyTitle)),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Constrained(
            maxWidth: 520,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(l.inviteReadyText(deviceName), style: theme.textTheme.bodyLarge, textAlign: TextAlign.center),
                const SizedBox(height: 24),
                QrBox(key: const Key('invite.qr'), data: invite.link),
                const SizedBox(height: 16),
                if (invite.expiresAt != null)
                  Text(
                    l.inviteOneTime(formatDateTime(l, invite.expiresAt!)),
                    style: theme.textTheme.bodyMedium,
                    textAlign: TextAlign.center,
                  ),
                const SizedBox(height: 16),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(12),
                    child: SelectableText(
                      invite.link,
                      key: const Key('invite.text'),
                      style: theme.textTheme.bodySmall?.copyWith(fontFamily: 'monospace'),
                    ),
                  ),
                ),
                const SizedBox(height: 16),
                Row(
                  children: [
                    Expanded(
                      child: OutlinedButton.icon(
                        key: const Key('invite.copy'),
                        onPressed: () => copyText(context, invite.link),
                        icon: const Icon(Icons.copy),
                        label: Text(l.copy),
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: FilledButton.icon(
                        key: const Key('invite.share'),
                        onPressed: () => platform.shareText(
                          l.inviteShareText(invite.link),
                          subject: l.inviteShareSubject,
                          title: l.share,
                        ),
                        icon: const Icon(Icons.share),
                        label: Text(l.share),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 24),
                Text(l.inviteHowTo, style: theme.textTheme.bodySmall),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// Static vless:// links of a device (one per server); they contain the
/// device's credentials.
class StaticLinksScreen extends StatelessWidget {
  const StaticLinksScreen({super.key, required this.deviceName, required this.links});

  final String deviceName;
  final List<StaticLink> links;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(title: Text(l.staticTitle(deviceName))),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(24),
          children: [
            Constrained(
              maxWidth: 520,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Card(
                    color: KvnTokens.of(context).palette.warnSoft,
                    child: ListTile(
                      iconColor: KvnTokens.of(context).palette.onWarnSoft,
                      textColor: KvnTokens.of(context).palette.onWarnSoft,
                      leading: const Icon(Icons.lock_outline),
                      title: Text(l.staticSecretTitle),
                      subtitle: Text(l.staticSecretText),
                    ),
                  ),
                  if (links.isEmpty) Padding(padding: const EdgeInsets.all(16), child: Text(l.staticNone)),
                  for (final link in links) ...[
                    SectionTitle(link.server),
                    QrBox(data: link.url, size: 240),
                    const SizedBox(height: 12),
                    SelectableText(link.url, style: theme.textTheme.bodySmall?.copyWith(fontFamily: 'monospace')),
                    const SizedBox(height: 8),
                    OutlinedButton.icon(
                      onPressed: () => copyText(context, link.url),
                      icon: const Icon(Icons.copy),
                      label: Text(l.copy),
                    ),
                  ],
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
