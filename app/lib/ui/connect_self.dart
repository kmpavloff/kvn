import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../state/app_controller.dart';
import 'admin_common.dart';
import 'common.dart';
import 'theme.dart';

/// "Connect this device" (issue #16): the admin uses the VPN of the
/// network it manages on this device, in one step and without any
/// invitation to see, copy or scan. The app adds a person (or takes the one
/// with that name) and an app device for it, and accepts the device's
/// invitation itself (client.add, device.add with an invite,
/// profile.accept). If this device already connects through another
/// network, that access is replaced after a question: access that ended
/// at once, access that still works with `replace` (a VPN that is on
/// reconnects through this network, [AppController.acceptInvite]).
class ConnectSelfScreen extends StatefulWidget {
  const ConnectSelfScreen({super.key});

  @override
  State<ConnectSelfScreen> createState() => _ConnectSelfScreenState();
}

class _ConnectSelfScreenState extends State<ConnectSelfScreen> {
  late final TextEditingController _person;
  late final TextEditingController _device;
  bool _busy = false;
  Object? _error;

  /// The device made by an earlier try whose invite was not accepted (a
  /// retry gives it a new invite instead of adding another device).
  String? _deviceId;

  @override
  void initState() {
    super.initState();
    final app = AppScope.read(context);
    _person = TextEditingController();
    _device = TextEditingController(text: app.info?.device ?? '');
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      if (_person.text.isEmpty) _person.text = context.l.connectSelfPersonDefault;
      if (_device.text.trim().isEmpty) _device.text = context.l.connectSelfDeviceDefault;
    });
  }

  @override
  void dispose() {
    _person.dispose();
    _device.dispose();
    super.dispose();
  }

  Future<void> _connect() async {
    final l = context.l;
    final app = AppScope.read(context);
    final person = _person.text.trim();
    final device = _device.text.trim();
    if (person.isEmpty || device.isEmpty) {
      showMessage(context, l.connectSelfNamesRequired);
      return;
    }
    final p = app.profile;
    // Access that still works is replaced only with the user's yes.
    final replace = app.hasLiveAccess;
    if (p != null && !app.profileDamaged) {
      // Ask first, naming the access replaced: one that ended (revoked,
      // moved to another installation) or one that still works.
      final ok = await confirm(
        context,
        title: replace ? l.connectSelfReplaceLiveTitle : l.connectSelfReplaceTitle,
        text: replace ? l.connectSelfReplaceLiveText(p.clusterName) : l.connectSelfReplaceText(p.clusterName),
        action: l.connectSelfReplaceAction,
      );
      if (!ok || !mounted) return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final core = app.core;
      String link;
      if (_deviceId != null) {
        link = InviteLink.fromJson(await core.call('device.invite', {'device': _deviceId, 'ttl_sec': 3600})).link;
      } else {
        final clients = ClientInfo.listFrom(await core.call('client.list'));
        final same = clients.where((c) => c.name == person && c.status == 'active').firstOrNull;
        final clientId = same?.id ?? ClientInfo.fromJson(await core.call('client.add', {'name': person})).id;
        final d = AddedDevice.fromJson(
          await core.call('device.add', {
            'client': clientId,
            'name': device,
            'type': 'app',
            'invite': true,
            'invite_ttl_sec': 3600,
          }),
        );
        _deviceId = d.deviceId;
        link = d.invite?.link ?? '';
      }
      await app.acceptInvite(link, replace: replace);
      await app.reloadCluster();
      if (!mounted) return;
      showMessage(context, l.connectSelfDone(app.cluster?.name ?? ''));
      Navigator.of(context).popUntil((route) => route.isFirst);
    } catch (e) {
      if (mounted) setState(() => _error = e);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final app = AppScope.of(context);
    final network = app.cluster?.name ?? '';
    final own = app.hasOwnAccess;
    return PopScope(
      canPop: !_busy,
      child: Scaffold(
        appBar: AppBar(title: Text(l.connectSelfTitle)),
        body: SafeArea(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: Constrained(
              maxWidth: 560,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const IconBadge(icon: Icons.shield_outlined, size: 72),
                  const SizedBox(height: 16),
                  Text(l.connectSelfIntro(network), style: theme.textTheme.bodyLarge),
                  const SizedBox(height: 16),
                  if (own)
                    NoteCard(
                      key: const Key('connectSelf.already'),
                      icon: Icons.verified_user_outlined,
                      tone: Tone.good,
                      text: l.connectSelfAlready(network),
                    )
                  else ...[
                    if (app.hasLiveAccess) ...[
                      NoteCard(
                        key: const Key('connectSelf.foreign'),
                        icon: Icons.swap_horiz,
                        tone: Tone.warn,
                        title: l.foreignAccessTitle(app.profile!.clusterName),
                        text: l.connectSelfReplacesLive,
                      ),
                      const SizedBox(height: 16),
                    ],
                    TextField(
                      key: const Key('connectSelf.person'),
                      controller: _person,
                      enabled: !_busy,
                      textCapitalization: TextCapitalization.words,
                      decoration: InputDecoration(labelText: l.connectSelfPerson, helperText: l.connectSelfPersonHelp),
                    ),
                    const SizedBox(height: 16),
                    TextField(
                      key: const Key('connectSelf.device'),
                      controller: _device,
                      enabled: !_busy,
                      textCapitalization: TextCapitalization.sentences,
                      decoration: InputDecoration(labelText: l.deviceName),
                    ),
                    if (_error != null) ...[const SizedBox(height: 16), InlineError(error: _error!)],
                    const SizedBox(height: 24),
                    if (_busy) ...[
                      const LinearProgressIndicator(),
                      const SizedBox(height: 8),
                      Text(l.inviteAccepting, textAlign: TextAlign.center),
                      const SizedBox(height: 16),
                    ],
                    FilledButton(
                      key: const Key('connectSelf.go'),
                      onPressed: _busy ? null : _connect,
                      child: Text(l.connectSelfAction),
                    ),
                  ],
                  const SizedBox(height: 8),
                  TextButton(
                    onPressed: _busy ? null : () => Navigator.pop(context),
                    child: Text(own ? l.close : l.later),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// The offer to connect this device, on the People screen and after the
/// first server: while this device does not use the network it manages.
class ConnectSelfCard extends StatelessWidget {
  const ConnectSelfCard({super.key});

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    if (!app.canConnectSelf) return const SizedBox.shrink();
    final l = context.l;
    final p = KvnTokens.of(context).palette;
    final other = app.foreignAccess ? app.profile!.clusterName : null;
    return Card(
      key: const Key('connectSelf.card'),
      color: p.accentSoft,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(Icons.phone_android, color: p.onAccentSoft),
                const SizedBox(width: 12),
                Expanded(
                  child: Text(
                    l.connectSelfCardTitle,
                    style: Theme.of(context).textTheme.titleSmall?.copyWith(color: p.onAccentSoft),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 4),
            Text(
              other == null
                  ? l.connectSelfCardText
                  : app.hasLiveAccess
                  ? l.connectSelfCardForeign(other)
                  : l.connectSelfCardEnded(other),
              style: Theme.of(context).textTheme.bodyMedium?.copyWith(color: p.onAccentSoft),
            ),
            Align(
              alignment: Alignment.centerRight,
              child: FilledButton(
                key: const Key('connectSelf.open'),
                onPressed: () =>
                    Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const ConnectSelfScreen())),
                child: Text(l.connectSelfAction),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// The connection goes through another network than the one this device
/// manages (issue #16): said on the connection screen, with the switch to
/// the own network ("Connect this device", which asks first).
class ForeignAccessCard extends StatelessWidget {
  const ForeignAccessCard({super.key});

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    final p = app.profile;
    if (!app.foreignAccess || p == null) return const SizedBox.shrink();
    final l = context.l;
    return Padding(
      padding: const EdgeInsets.only(bottom: 16),
      child: NoteCard(
        key: const Key('foreignAccess'),
        icon: Icons.swap_horiz,
        tone: Tone.warn,
        title: l.foreignAccessTitle(p.clusterName),
        text: l.foreignAccessText(app.cluster?.name ?? ''),
        action: TextButton(
          key: const Key('foreignAccess.switch'),
          onPressed: () => Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const ConnectSelfScreen())),
          child: Text(l.foreignAccessSwitch(app.cluster?.name ?? '')),
        ),
      ),
    );
  }
}
