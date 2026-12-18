import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../l10n/app_localizations.dart';
import '../state/app_controller.dart';
import 'add_server.dart';
import 'admin_common.dart';
import 'admin_join.dart';
import 'common.dart';
import 'connect_self.dart';
import 'connections.dart';
import 'create_cluster.dart';
import 'recover.dart';
import 'takeover.dart';
import 'theme.dart';

// Several managed networks on one device (issue #17, part 3): the active
// one's name in the admin tabs with a way to switch, the sheet to switch,
// create or join another, and the page an admin tab is replaced by while
// the active network is not ready (unfinished setup, a join waiting, a
// recovery or takeover to finish, damaged data).

/// A managed network's name for lists (its ID if it has no name yet).
String managedName(AppLocalizations l, ManagedNetwork n) {
  if (n.name.isNotEmpty) return n.name;
  if (n.clusterId.isNotEmpty) return groupHex(n.clusterId);
  return l.networkUnnamed;
}

/// What this device is in managed network [n], in a few words: its role,
/// or what is left to do there.
String managedStatus(AppLocalizations l, ManagedNetwork n) => switch (n.state) {
  'joining' => l.networkStateJoining,
  'recovering' => l.networkStateRecovering,
  'takeover' => l.networkStateTakeover,
  'damaged' => l.networkStateDamaged,
  _ when n.setupUnfinished => l.networkStateUnfinished,
  _ => n.role == null ? '' : roleName(l, n.role!),
};

/// The tone of [managedStatus].
Tone managedTone(ManagedNetwork n) => switch (n.state) {
  'damaged' => Tone.bad,
  'joining' || 'recovering' || 'takeover' => Tone.warn,
  _ when n.setupUnfinished => Tone.warn,
  _ => Tone.neutral,
};

/// Makes managed network [n] the active one, with a message; errors
/// (e.g. `busy` while a server is being set up) become a message.
Future<bool> switchNetwork(BuildContext context, ManagedNetwork n) async {
  final app = AppScope.read(context);
  if (n.active) return true;
  final l = context.l;
  final done = await runBusy(context, () async {
    await app.useNetwork(n.id);
    return true;
  });
  if (done == true && context.mounted) showMessage(context, l.networkSwitched(managedName(l, n)));
  return done == true;
}

/// Opens what is left to do in the active network: setting it up (a
/// server), the join's wait, the recovery or the takeover.
void continueNetwork(BuildContext context, ManagedNetwork n) {
  final app = AppScope.read(context);
  final Widget screen = switch (n.state) {
    'joining' => const AdminJoinScreen(),
    'recovering' => const RecoverScreen(),
    'takeover' => const TakeoverScreen(),
    'damaged' => const RecoverScreen(),
    _ when app.setupUnfinished => const AddServerScreen(),
    _ => const AddServerScreen(),
  };
  Navigator.push(context, MaterialPageRoute<void>(builder: (_) => screen));
}

/// Stops managing the active network [n] on this device (admin.leave; a
/// pending join is cancelled instead), after a question that says what it
/// means for this role. Returns whether it was done.
Future<bool> leaveNetwork(BuildContext context, ManagedNetwork n) async {
  final app = AppScope.read(context);
  final l = context.l;
  final name = managedName(l, n);
  if (n.state == 'joining') {
    final ok = await confirm(
      context,
      title: l.joinCancelTitle,
      text: l.joinCancelText,
      action: l.joinCancelAction,
      destructive: true,
    );
    if (!ok || !context.mounted) return false;
    final r = await runBusy(context, () async {
      await app.cancelJoin(n.id);
      return true;
    });
    return r == true;
  }
  final main = n.role == AdminRole.main;
  final unfinished = n.setupUnfinished || n.state == 'recovering';
  final ok = await confirm(
    context,
    title: l.networkLeaveTitle(name),
    text: switch (n) {
      _ when n.setupUnfinished => l.networkDropText(name),
      _ when n.state == 'recovering' => l.networkDropRecoveryText,
      _ when main => l.networkLeaveMainText(name),
      _ => l.leaveText,
    },
    action: unfinished ? l.networkDrop : l.networkLeave,
    destructive: true,
  );
  if (!ok || !context.mounted) return false;
  final r = await runBusy(context, () async {
    if (!n.active) await app.useNetwork(n.id);
    await app.forgetAdminRole(force: main || unfinished);
    return true;
  });
  if (r == true && context.mounted) showMessage(context, l.networkLeft(name));
  return r == true;
}

/// The sheet to switch the managed network: tap one to manage it; create
/// another, join another as an administrator, or open every network of
/// this device.
Future<void> showNetworkSheet(BuildContext context) {
  final p = KvnTokens.of(context).palette;
  final dark = Theme.of(context).brightness == Brightness.dark;
  return showModalBottomSheet<void>(
    context: context,
    useSafeArea: true,
    isScrollControlled: true,
    backgroundColor: dark ? p.raised : p.card,
    shape: const RoundedRectangleBorder(borderRadius: BorderRadius.vertical(top: Radius.circular(kvnCardRadius))),
    builder: (sheet) {
      final l = sheet.l;
      final app = AppScope.of(sheet);
      void open(Widget screen) {
        Navigator.pop(sheet);
        Navigator.push(context, MaterialPageRoute<void>(builder: (_) => screen));
      }

      return SafeArea(
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(20, 20, 20, 8),
                child: Text(l.networkSheetTitle, style: Theme.of(sheet).textTheme.titleMedium),
              ),
              for (final n in app.networks)
                ListTile(
                  key: Key('sheet.network.${n.id}'),
                  leading: Icon(
                    n.active ? Icons.radio_button_checked : Icons.radio_button_unchecked,
                    color: n.active ? p.primary : p.muted,
                  ),
                  title: Text(managedName(l, n)),
                  subtitle: Text(managedStatus(l, n)),
                  onTap: () async {
                    Navigator.pop(sheet);
                    if (!n.active) await switchNetwork(context, n);
                  },
                ),
              const Divider(),
              ListTile(
                key: const Key('sheet.createNetwork'),
                leading: const Icon(Icons.add),
                title: Text(l.networkCreateAnother),
                onTap: () => open(const CreateClusterScreen(another: true)),
              ),
              ListTile(
                key: const Key('sheet.joinNetwork'),
                leading: const Icon(Icons.add_moderator_outlined),
                title: Text(l.networkJoinAnother),
                onTap: () => open(const AdminJoinScreen(another: true)),
              ),
              ListTile(
                key: const Key('sheet.allNetworks'),
                leading: const Icon(Icons.list),
                title: Text(l.networksAll),
                onTap: () => open(const ConnectionsScreen()),
              ),
            ],
          ),
        ),
      );
    },
  );
}

/// The admin tab of an active network that is not ready for admin work
/// while another one is (issue #16 per network: no people or servers
/// tabs for a network with nothing in it): what is left to do there, and
/// the way to another network (the title).
class NetworkPendingScreen extends StatelessWidget {
  const NetworkPendingScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final app = AppScope.of(context);
    final n = app.activeManaged;
    final name = n == null ? (app.cluster?.name ?? '') : managedName(l, n);
    final (String title, String text) = switch (n?.state) {
      _ when app.adminDataDamaged => (l.dataDamagedTitle, l.dataDamagedAdmin),
      'joining' => (l.joinPendingTitle(n!.join?.clusterName ?? name), l.joinPendingText),
      'recovering' => (l.pendingRecoveringTitle, l.pendingRecoveringText),
      'takeover' => (l.pendingTakeoverTitle, l.pendingTakeoverText),
      _ when app.setupUnfinished => (l.pendingUnfinishedTitle(name), l.pendingUnfinishedText),
      _ => (l.pendingNoneTitle, l.pendingNoneText),
    };
    final canContinue = n != null && (app.setupUnfinished || n.state != 'ready');
    return Scaffold(
      appBar: AppBar(title: NetworkTitle(title: l.navNetwork)),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Constrained(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  NoteCard(
                    key: const Key('network.pending'),
                    icon: app.adminDataDamaged ? Icons.warning_amber : Icons.construction_outlined,
                    tone: app.adminDataDamaged ? Tone.bad : Tone.warn,
                    title: title,
                    text: text,
                  ),
                  const SizedBox(height: 16),
                  if (canContinue)
                    FilledButton(
                      key: const Key('network.continue'),
                      onPressed: () => continueNetwork(context, n),
                      child: Text(l.networkContinue),
                    ),
                  if (n != null && n.state != 'takeover' && n.state != 'damaged' && (canContinue || n.ready)) ...[
                    const SizedBox(height: 8),
                    TextButton(
                      key: const Key('network.drop'),
                      onPressed: () => leaveNetwork(context, n),
                      child: Text(n.state == 'joining' ? l.joinCancelAction : l.networkDrop),
                    ),
                  ],
                  const SizedBox(height: 8),
                  OutlinedButton.icon(
                    key: const Key('network.others'),
                    onPressed: () => showNetworkSheet(context),
                    icon: const Icon(Icons.swap_horiz),
                    label: Text(l.networkOthers),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// "Connect this device" for managed network [n]: makes it the active one
/// and opens the screen that adds its connection.
Future<void> connectSelfTo(BuildContext context, ManagedNetwork n) async {
  if (!await switchNetwork(context, n) || !context.mounted) return;
  await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const ConnectSelfScreen()));
}
