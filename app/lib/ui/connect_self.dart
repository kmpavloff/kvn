import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../state/app_controller.dart';
import 'admin_common.dart';
import 'common.dart';
import 'theme.dart';

/// "Connect this device" (issue #16): the admin uses the VPN of the
/// network it manages on this device, in one step and without any
/// invitation to see, copy or scan. The app adds a person and an app
/// device for it, and accepts the device's invitation itself (client.add,
/// device.add with an invite, profile.accept). It first looks whether the
/// network knows this device already ([AppController.planConnectSelf]):
/// then there is nothing to add, or its device gets a new invite
/// (device.invite), or its person a new device — never a second person
/// for the same app. Connections through other networks stay: this one is
/// added next to them and becomes the one in use (a VPN that is on
/// reconnects through it, [AppController.acceptInvite]; issue #17).
class ConnectSelfScreen extends StatefulWidget {
  const ConnectSelfScreen({super.key});

  @override
  State<ConnectSelfScreen> createState() => _ConnectSelfScreenState();
}

class _ConnectSelfScreenState extends State<ConnectSelfScreen> {
  late final TextEditingController _person;
  late final TextEditingController _device;
  bool _busy = false;
  bool _checking = false;
  Object? _error;

  /// What the network knows of this device; null until checked (or the
  /// check failed: the action checks again).
  SelfPlan? _plan;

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
      if (AppScope.read(context).ownAccess == null) _check();
    });
  }

  @override
  void dispose() {
    _person.dispose();
    _device.dispose();
    super.dispose();
  }

  Future<void> _check() async {
    setState(() {
      _checking = true;
      _error = null;
    });
    try {
      final plan = await AppScope.read(context).planConnectSelf();
      if (mounted) setState(() => _plan = plan);
    } catch (e) {
      if (mounted) setState(() => _error = e);
    } finally {
      if (mounted) setState(() => _checking = false);
    }
  }

  Future<void> _connect() async {
    final l = context.l;
    final app = AppScope.read(context);
    final person = _person.text.trim();
    final device = _device.text.trim();
    final known = _plan;
    if ((known?.clientId == null && person.isEmpty) || (known?.deviceId == null && device.isEmpty)) {
      showMessage(context, l.connectSelfNamesRequired);
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final core = app.core;
      final plan = _plan ??= await app.planConnectSelf();
      if (plan.connected) return;
      String link;
      if (plan.deviceId case final id?) {
        link = InviteLink.fromJson(
          await core.call('device.invite', {'device': id, 'ttl_sec': 3600, if (plan.reset) 'reset': true}),
        ).link;
      } else {
        var clientId = plan.clientId;
        if (clientId == null) {
          final clients = ClientInfo.listFrom(await core.call('client.list'));
          final same = clients.where((c) => c.name == person && c.status == 'active').firstOrNull;
          clientId = same?.id ?? ClientInfo.fromJson(await core.call('client.add', {'name': person})).id;
        }
        final d = AddedDevice.fromJson(
          await core.call('device.add', {
            'client': clientId,
            'name': device,
            'type': 'app',
            'invite': true,
            'invite_ttl_sec': 3600,
          }),
        );
        // Kept before the invite is accepted: a retry (also after a
        // restart) gives this device a new invite.
        await app.rememberSelfDevice(SelfDevice(client: clientId, device: d.deviceId));
        _plan = SelfPlan(
          clientId: clientId,
          clientName: plan.clientName.isNotEmpty ? plan.clientName : person,
          deviceId: d.deviceId,
          deviceName: device,
        );
        link = d.invite?.link ?? '';
      }
      await app.acceptInvite(link);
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
    final own = app.ownAccess != null || _plan?.connected == true;
    final other = app.profileDamaged ? null : app.profile;
    final plan = _plan;
    final working = _busy || _checking;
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
                    if (other != null && other.clusterId != app.cluster?.id) ...[
                      NoteCard(
                        key: const Key('connectSelf.foreign'),
                        icon: Icons.add_link,
                        tone: Tone.neutral,
                        text: l.connectSelfAdds(other.clusterName),
                      ),
                      const SizedBox(height: 16),
                    ],
                    if (plan?.deviceId != null)
                      NoteCard(
                        key: const Key('connectSelf.known'),
                        icon: Icons.person_outline,
                        tone: Tone.neutral,
                        text: l.connectSelfKnownDevice(plan!.clientName, plan.deviceName),
                      )
                    else ...[
                      if (plan?.clientId != null) ...[
                        NoteCard(
                          key: const Key('connectSelf.knownPerson'),
                          icon: Icons.person_outline,
                          tone: Tone.neutral,
                          text: l.connectSelfKnownPerson(plan!.clientName),
                        ),
                        const SizedBox(height: 16),
                      ] else ...[
                        TextField(
                          key: const Key('connectSelf.person'),
                          controller: _person,
                          enabled: !working,
                          textCapitalization: TextCapitalization.words,
                          decoration: InputDecoration(
                            labelText: l.connectSelfPerson,
                            helperText: l.connectSelfPersonHelp,
                          ),
                        ),
                        const SizedBox(height: 16),
                      ],
                      TextField(
                        key: const Key('connectSelf.device'),
                        controller: _device,
                        enabled: !working,
                        textCapitalization: TextCapitalization.sentences,
                        decoration: InputDecoration(labelText: l.deviceName),
                      ),
                    ],
                    if (_error != null) ...[const SizedBox(height: 16), InlineError(error: _error!)],
                    const SizedBox(height: 24),
                    if (_checking) ...[const LinearProgressIndicator(), const SizedBox(height: 16)],
                    if (_busy) ...[
                      const LinearProgressIndicator(),
                      const SizedBox(height: 8),
                      Text(l.inviteAccepting, textAlign: TextAlign.center),
                      const SizedBox(height: 16),
                    ],
                    FilledButton(
                      key: const Key('connectSelf.go'),
                      onPressed: working ? null : _connect,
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
            Text(l.connectSelfCardText, style: Theme.of(context).textTheme.bodyMedium?.copyWith(color: p.onAccentSoft)),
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
