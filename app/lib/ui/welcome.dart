import 'package:material_ui/material_ui.dart';

import '../state/app_controller.dart';
import 'accept_invite.dart';
import 'common.dart';
import 'create_cluster.dart';
import 'settings.dart';

/// First launch: join with an invite, or set up one's own server.
class WelcomeScreen extends StatelessWidget {
  const WelcomeScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final name = AppScope.of(context).info?.name ?? '';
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
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 480),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Icon(Icons.shield_outlined, size: 72, color: theme.colorScheme.primary),
                const SizedBox(height: 16),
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
                  title: l.welcomeSetup,
                  text: l.welcomeSetupText,
                  onTap: () =>
                      Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const CreateClusterScreen())),
                ),
              ],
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
    final scheme = Theme.of(context).colorScheme;
    final fg = primary ? scheme.onPrimaryContainer : scheme.onSurface;
    return Card(
      color: primary ? scheme.primaryContainer : scheme.surfaceContainerLow,
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Row(
            children: [
              Icon(icon, size: 32, color: fg),
              const SizedBox(width: 16),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(title, style: Theme.of(context).textTheme.titleMedium?.copyWith(color: fg)),
                    const SizedBox(height: 4),
                    Text(text, style: Theme.of(context).textTheme.bodyMedium?.copyWith(color: fg)),
                  ],
                ),
              ),
              Icon(Icons.chevron_right, color: fg),
            ],
          ),
        ),
      ),
    );
  }
}
