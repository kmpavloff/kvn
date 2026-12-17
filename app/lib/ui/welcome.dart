import 'package:material_ui/material_ui.dart';

import '../state/app_controller.dart';
import 'accept_invite.dart';
import 'add_server.dart';
import 'admin_join.dart';
import 'common.dart';
import 'create_cluster.dart';
import 'recover.dart';
import 'settings.dart';
import 'theme.dart';

/// First launch: join with an invite, or set up one's own server; quieter:
/// restore control of a network, or add this device to one's network as
/// an admin device. A "set up my own server" left before a server exists
/// comes back here: setting up continues with the server.
class WelcomeScreen extends StatelessWidget {
  const WelcomeScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final app = AppScope.of(context);
    final name = app.info?.name ?? '';
    final unfinished = app.setupUnfinished ? app.cluster?.name ?? '' : null;
    return Scaffold(
      appBar: AppBar(
        actions: [
          IconButton(
            tooltip: l.navSettings,
            icon: const Icon(Icons.settings_outlined),
            onPressed: () => Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const SettingsScreen())),
          ),
        ],
      ),
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 480),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (app.adminDataDamaged || app.profileDamaged) ...[
                    DataDamagedNotice(admin: app.adminDataDamaged, profile: app.profileDamaged),
                    const SizedBox(height: 24),
                  ],
                  const JoinPendingCard(),
                  const IconBadge(icon: Icons.shield_outlined, size: 96),
                  const SizedBox(height: 24),
                  Text(
                    name.isEmpty ? l.welcomeTitleNoName : l.welcomeTitle(name),
                    style: theme.textTheme.headlineMedium,
                    textAlign: TextAlign.center,
                  ),
                  const SizedBox(height: 8),
                  Text(l.welcomeText, style: theme.textTheme.bodyLarge, textAlign: TextAlign.center),
                  const SizedBox(height: 32),
                  _Choice(
                    key: const Key('welcome.invite'),
                    icon: Icons.mail_outline,
                    title: l.welcomeHaveInvite,
                    text: l.welcomeHaveInviteText,
                    primary: true,
                    onTap: () =>
                        Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const AcceptInviteScreen())),
                  ),
                  const SizedBox(height: 12),
                  _Choice(
                    key: const Key('welcome.setup'),
                    icon: Icons.dns_outlined,
                    title: unfinished != null ? l.welcomeSetupContinue : l.welcomeSetup,
                    text: unfinished != null ? l.welcomeSetupContinueText(unfinished) : l.welcomeSetupText,
                    onTap: () => Navigator.push(
                      context,
                      MaterialPageRoute<void>(
                        builder: (_) => unfinished != null ? const AddServerScreen() : const CreateClusterScreen(),
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),
                  TextButton(
                    key: const Key('welcome.recover'),
                    onPressed: () =>
                        Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const RecoverScreen())),
                    child: Text(l.recoverEntry, textAlign: TextAlign.center),
                  ),
                  if (!app.joinPending)
                    TextButton(
                      key: const Key('welcome.join'),
                      onPressed: () =>
                          Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const AdminJoinScreen())),
                      child: Text(l.welcomeJoinAdmin, textAlign: TextAlign.center),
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

class _Choice extends StatelessWidget {
  const _Choice({
    super.key,
    required this.icon,
    required this.title,
    required this.text,
    required this.onTap,
    this.primary = false,
  });

  final IconData icon;
  final String title;
  final String text;
  final VoidCallback onTap;
  final bool primary;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    // The invite (what a family member has) is the highlighted way in.
    final fg = primary ? p.onAccentSoft : p.text;
    final muted = primary ? p.onAccentSoft : p.muted;
    return Card(
      color: primary ? p.accentSoft : null,
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Row(
            children: [
              Icon(icon, size: 28, color: primary ? fg : p.primary),
              const SizedBox(width: 16),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(title, style: theme.textTheme.titleMedium?.copyWith(color: fg)),
                    const SizedBox(height: 4),
                    Text(text, style: theme.textTheme.bodyMedium?.copyWith(color: muted)),
                  ],
                ),
              ),
              Icon(Icons.chevron_right, color: muted),
            ],
          ),
        ),
      ),
    );
  }
}
