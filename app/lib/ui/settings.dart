import 'dart:async';
import 'dart:convert';

import 'package:material_ui/material_ui.dart';

import '../core/kvn_core.dart';
import '../core/models.dart';
import '../state/app_controller.dart';
import 'accept_invite.dart';
import 'add_server.dart';
import 'admin_common.dart';
import 'admin_join.dart';
import 'admins.dart';
import 'common.dart';
import 'connect_self.dart';
import 'connections.dart';
import 'create_cluster.dart';
import 'network_rules.dart';
import 'networks.dart';
import 'recover.dart';

/// Language, diagnostics, versions; the network this device manages (its
/// name, ID and this device's role) and its admin devices; the "other
/// role" entries: apply an invitation (in every state), connect this
/// device to its own network, set up a server, join a network as an admin
/// device, restore control.
class SettingsScreen extends StatefulWidget {
  const SettingsScreen({super.key});

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> with Loading<SettingsScreen, CoreVersion> {
  @override
  Future<CoreVersion> load() async => CoreVersion.fromJson(await AppScope.read(context).core.call('core.version'));

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final app = AppScope.of(context);
    final info = app.info;
    final v = data;
    final cluster = app.cluster;
    return Scaffold(
      appBar: AppBar(title: Text(l.navSettings)),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.symmetric(vertical: 8),
          children: [
            Constrained(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (app.adminDataDamaged || app.profileDamaged)
                    Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
                      child: DataDamagedNotice(admin: app.adminDataDamaged, profile: app.profileDamaged),
                    ),
                  SectionTitle(l.settingsLanguage),
                  RadioGroup<String>(
                    groupValue: app.locale?.languageCode ?? '',
                    onChanged: (code) => app.setLocale(code == null || code.isEmpty ? null : Locale(code)),
                    child: Column(
                      children: [
                        RadioListTile<String>(key: const Key('lang.system'), value: '', title: Text(l.languageSystem)),
                        const RadioListTile<String>(key: Key('lang.ru'), value: 'ru', title: Text('Русский')),
                        const RadioListTile<String>(key: Key('lang.en'), value: 'en', title: Text('English')),
                      ],
                    ),
                  ),
                  if (app.adminReady && cluster != null) ...[
                    SectionTitle(l.settingsNetwork),
                    if (app.networksSupported)
                      ListTile(
                        key: const Key('settings.network'),
                        leading: const Icon(Icons.swap_horiz),
                        title: Text(l.networkOf(cluster.name)),
                        subtitle: Text(
                          app.networks.length > 1 ? l.settingsNetworkSwitchText : l.settingsNetworkAddText,
                        ),
                        trailing: Text(
                          l.connectionChange,
                          style: Theme.of(context).textTheme.labelLarge
                              ?.copyWith(color: Theme.of(context).colorScheme.primary),
                        ),
                        onTap: () => showNetworkSheet(context),
                      ),
                    Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 16),
                      child: Column(
                        children: [
                          InfoRow(label: l.clusterNameLabel, value: cluster.name),
                          InfoRow(label: l.networkId, value: groupHex(cluster.id), mono: true),
                          InfoRow(label: l.clusterRole, value: roleName(l, myRole(app)!)),
                          InfoRow(label: l.xrayForServers, value: app.xrayBundled ? l.xrayBundled : l.xrayDownloaded),
                          OverwriteNotes(test: (n) => n.kind == 'cluster'),
                        ],
                      ),
                    ),
                    ListTile(
                      key: const Key('settings.rename'),
                      leading: const Icon(Icons.edit_outlined),
                      title: Text(l.renameNetwork),
                      subtitle: Text(l.renameNetworkText),
                      onTap: () => renameNetwork(context),
                    ),
                    ListTile(
                      key: const Key('settings.admins'),
                      leading: const Icon(Icons.admin_panel_settings_outlined),
                      title: Text(l.settingsAdmins),
                      subtitle: Text(l.settingsAdminsText),
                      onTap: () =>
                          Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const AdminsScreen())),
                    ),
                    ListTile(
                      key: const Key('settings.networkRules'),
                      leading: const Icon(Icons.alt_route),
                      title: Text(l.settingsNetworkRules),
                      subtitle: Text(l.settingsNetworkRulesText),
                      onTap: () =>
                          Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const NetworkRulesScreen())),
                    ),
                    if (app.canConnectSelf)
                      ListTile(
                        key: const Key('settings.connectSelf'),
                        leading: const Icon(Icons.phone_android),
                        title: Text(l.connectSelfTitle),
                        subtitle: Text(l.connectSelfCardText),
                        onTap: () =>
                            Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const ConnectSelfScreen())),
                      ),
                    if (cluster.recovery case final r? when r.unrecovered.isNotEmpty)
                      ListTile(
                        key: const Key('settings.recoverMore'),
                        leading: const Icon(Icons.key_outlined),
                        title: Text(l.settingsRecoverMore),
                        subtitle: Text(l.settingsRecoverMoreText(r.unrecovered.join(', '))),
                        onTap: () =>
                            Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const RecoverScreen())),
                      ),
                  ],
                  SectionTitle(l.settingsMore),
                  if (app.isClient || app.accesses.isNotEmpty || app.networks.isNotEmpty)
                    ListTile(
                      key: const Key('settings.connections'),
                      leading: const Icon(Icons.hub_outlined),
                      title: Text(l.connectionsTitle),
                      subtitle: Text(l.settingsConnectionsText),
                      onTap: () =>
                          Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const ConnectionsScreen())),
                    ),
                  // Always: a new invitation must be reachable also on a
                  // device that connects already.
                  ListTile(
                    key: const Key('settings.invite'),
                    leading: const Icon(Icons.mail_outline),
                    title: Text(l.welcomeHaveInvite),
                    subtitle: Text(app.isClient ? l.settingsInviteAddText : l.settingsInviteText),
                    onTap: () =>
                        Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const AcceptInviteScreen())),
                  ),
                  if (app.managesAny && app.networksSupported) ...[
                    ListTile(
                      key: const Key('settings.createNetwork'),
                      leading: const Icon(Icons.dns_outlined),
                      title: Text(l.networkCreateAnother),
                      subtitle: Text(l.settingsCreateAnotherText),
                      onTap: () => Navigator.push(
                        context,
                        MaterialPageRoute<void>(builder: (_) => const CreateClusterScreen(another: true)),
                      ),
                    ),
                    ListTile(
                      key: const Key('settings.joinNetwork'),
                      leading: const Icon(Icons.add_moderator_outlined),
                      title: Text(l.networkJoinAnother),
                      subtitle: Text(l.settingsJoinAnotherText),
                      onTap: () => Navigator.push(
                        context,
                        MaterialPageRoute<void>(builder: (_) => const AdminJoinScreen(another: true)),
                      ),
                    ),
                    ListTile(
                      key: const Key('settings.recoverNetwork'),
                      leading: const Icon(Icons.key_outlined),
                      title: Text(l.networkRecoverAnother),
                      subtitle: Text(l.settingsRecoverText),
                      onTap: () => Navigator.push(
                        context,
                        MaterialPageRoute<void>(builder: (_) => RecoverScreen(add: app.isAdmin)),
                      ),
                    ),
                  ],
                  if (!app.managesAny)
                    ListTile(
                      key: const Key('settings.setup'),
                      leading: const Icon(Icons.dns_outlined),
                      title: Text(app.setupUnfinished ? l.welcomeSetupContinue : l.welcomeSetup),
                      subtitle: Text(
                        app.setupUnfinished ? l.welcomeSetupContinueText(cluster?.name ?? '') : l.settingsSetupText,
                      ),
                      onTap: () => Navigator.push(
                        context,
                        MaterialPageRoute<void>(
                          builder: (_) => app.setupUnfinished ? const AddServerScreen() : const CreateClusterScreen(),
                        ),
                      ),
                    ),
                  if (!app.managesAny && !app.joinPending)
                    ListTile(
                      key: const Key('settings.join'),
                      leading: const Icon(Icons.add_moderator_outlined),
                      title: Text(l.welcomeJoinAdmin),
                      subtitle: Text(l.settingsJoinText),
                      onTap: () =>
                          Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const AdminJoinScreen())),
                    ),
                  if (app.joinPending)
                    ListTile(
                      key: const Key('settings.joinPending'),
                      leading: const Icon(Icons.hourglass_top),
                      title: Text(l.joinPendingTitle(cluster?.join?.clusterName ?? '')),
                      subtitle: Text(l.joinPendingText),
                      onTap: () =>
                          Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const AdminJoinScreen())),
                    ),
                  if (!app.managesAny)
                    ListTile(
                      key: const Key('settings.recover'),
                      leading: const Icon(Icons.key_outlined),
                      title: Text(l.settingsRecover),
                      subtitle: Text(l.settingsRecoverText),
                      onTap: () =>
                          Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const RecoverScreen())),
                    ),
                  ListTile(
                    key: const Key('settings.diagnostics'),
                    leading: const Icon(Icons.bug_report_outlined),
                    title: Text(l.diagnostics),
                    subtitle: Text(l.diagnosticsText),
                    onTap: () =>
                        Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const DiagnosticsScreen())),
                  ),
                  SectionTitle(l.settingsAbout),
                  Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 16),
                    child: Column(
                      children: [
                        InfoRow(
                          label: l.versionApp,
                          value: '${info?.name ?? ''} ${info?.version ?? ''} (${info?.build ?? ''})',
                        ),
                        InfoRow(label: l.versionCore, value: v == null ? '…' : '${v.version} (API ${v.api})'),
                        InfoRow(label: l.versionXrayClient, value: v?.xrayCore ?? '…'),
                        InfoRow(label: l.versionXrayServer, value: v?.xrayNode ?? '…'),
                        InfoRow(label: l.versionSystem, value: info?.os ?? ''),
                      ],
                    ),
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

/// Asks for the network's new name and renames it (cluster.rename): any
/// administrator may; the family's apps see it with their next check.
Future<void> renameNetwork(BuildContext context) async {
  final app = AppScope.read(context);
  final l = context.l;
  final ctl = TextEditingController(text: app.cluster?.name ?? '');
  final name = await showDialog<String>(
    context: context,
    builder: (_) {
      String? error;
      return StatefulBuilder(
        builder: (dialog, setState) {
          void submit() {
            final v = ctl.text.trim();
            if (v.isEmpty || utf8.encode(v).length > 32) {
              setState(() => error = l.renameNetworkInvalid);
              return;
            }
            Navigator.pop(dialog, v);
          }

          return AlertDialog(
            title: Text(l.renameNetwork),
            content: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(l.renameNetworkText),
                const SizedBox(height: 16),
                TextField(
                  key: const Key('rename.name'),
                  controller: ctl,
                  autofocus: true,
                  textCapitalization: TextCapitalization.sentences,
                  decoration: InputDecoration(labelText: l.clusterNameLabel, errorText: error),
                  onChanged: (_) {
                    if (error != null) setState(() => error = null);
                  },
                  onSubmitted: (_) => submit(),
                ),
              ],
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(dialog),
                child: Text(MaterialLocalizations.of(dialog).cancelButtonLabel),
              ),
              FilledButton(key: const Key('rename.ok'), onPressed: submit, child: Text(l.renameNetworkAction)),
            ],
          );
        },
      );
    },
  );
  // The controller is left to the garbage collector: the dialog may still
  // be animating out.
  if (name == null || name == app.cluster?.name || !context.mounted) return;
  final done = await runBusy(context, () async {
    await app.core.call('cluster.rename', {'name': name});
    await app.reloadCluster();
    return true;
  });
  if (done == true && context.mounted) showMessage(context, l.renameNetworkDone(name));
}

/// Builds the diagnostics report from what the core offers without
/// secrets: versions, cluster and profile state, server list and health,
/// VPN state, the split tunnelling summary (modes and counts), recent
/// operations and events. Not included on purpose: vpn.config, device
/// links and invites (credentials), device and client names beyond
/// counts, the user's sites and list names, the selected apps (only their
/// mode and count; docs/M5.md, 13.1).
Future<String> buildDiagnostics(AppController app) async {
  final core = app.core;
  Future<Object?> safe(String method, [Map<String, Object?>? params]) async {
    try {
      return await core.call(method, params).timeout(const Duration(seconds: 40));
    } on CoreException catch (e) {
      return {'error': e.rawCode, 'message': e.message};
    } on TimeoutException {
      return {'error': 'timeout'};
    }
  }

  final info = app.info;
  final report = <String, Object?>{
    'generated_at': DateTime.now().toUtc().toIso8601String(),
    'app': {
      'name': info?.name,
      'version': info?.version,
      'build': info?.build,
      'platform': info?.platform,
      'os': info?.os,
      'device': info?.device,
      'locale': app.locale?.languageCode ?? 'system',
    },
    'core': await safe('core.version'),
    'cluster': _withoutLinks(await safe('cluster.state')),
    if (app.networksSupported) 'networks': _networksWithoutLinks(await safe('cluster.list')),
    if (app.isAdmin) 'servers': await safe('server.list'),
    if (app.isAdmin) 'server_status': await safe('server.status'),
    'profile': app.isClient ? await safe('profile.state') : null,
    'vpn': await safe('vpn.state'),
    if (app.isClient && app.routingOffered) 'routing': _routingSummary(await safe('routing.get')),
    if (app.appsOffered) 'apps': _appsSummary(await safe('routing.apps_get')),
    'operations': await safe('operation.list'),
    'recent_events': [
      for (final e in app.recentEvents)
        {'seq': e.seq, 'type': e.type, 'time': e.time?.toIso8601String(), 'data': e.data},
    ],
  };
  return const JsonEncoder.withIndent('  ').convert(report);
}

/// Only the summary of routing.get (modes and counts) or its error code:
/// never the entries, list names or files.
Object? _routingSummary(Object? r) {
  if (r is! Map) return null;
  if (r['error'] != null) return {'error': r['error']};
  return r['summary'];
}

/// Only the per-app mode and how many apps are selected (or the error
/// code): never the packages (which apps are installed is personal).
Object? _appsSummary(Object? r) {
  if (r is! Map) return null;
  if (r['error'] != null) return {'error': r['error']};
  return {'mode': r['mode'], 'packages': r['packages'] is List ? (r['packages'] as List).length : 0};
}

/// cluster.state without the pending join's answer link (`kvn://r/`):
/// links of the second admin device never leave in a report.
Object? _withoutLinks(Object? state) {
  if (state is! Map) return state;
  final join = state['join'];
  if (join is! Map) return state;
  return {
    ...state,
    'join': {...join}..remove('request'),
  };
}

/// cluster.list without the pending joins' answer links.
Object? _networksWithoutLinks(Object? list) {
  if (list is! Map || list['networks'] is! List) return list;
  return {
    ...list,
    'networks': [for (final n in list['networks'] as List) _withoutLinks(n)],
  };
}

/// Shows the diagnostics report before it leaves the device; save,
/// share or copy.
class DiagnosticsScreen extends StatefulWidget {
  const DiagnosticsScreen({super.key});

  @override
  State<DiagnosticsScreen> createState() => _DiagnosticsScreenState();
}

class _DiagnosticsScreenState extends State<DiagnosticsScreen> with Loading<DiagnosticsScreen, String> {
  @override
  Future<String> load() => buildDiagnostics(AppScope.read(context));

  String get _fileName {
    final t = DateTime.now();
    String two(int v) => v.toString().padLeft(2, '0');
    return 'kvn-diagnostics-${t.year}${two(t.month)}${two(t.day)}-${two(t.hour)}${two(t.minute)}.json';
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final platform = AppScope.read(context).platform;
    final text = data;
    return Scaffold(
      appBar: AppBar(
        title: Text(l.diagnostics),
        actions: [
          IconButton(
            tooltip: l.copy,
            onPressed: text == null ? null : () => copyText(context, text),
            icon: const Icon(Icons.copy),
          ),
          IconButton(
            tooltip: l.share,
            onPressed: text == null ? null : () => platform.shareText(text, subject: _fileName, title: l.share),
            icon: const Icon(Icons.share),
          ),
          IconButton(
            key: const Key('diagnostics.save'),
            tooltip: l.save,
            onPressed: text == null
                ? null
                : () async {
                    final ok = await platform.saveText(_fileName, text, mimeType: 'application/json');
                    if (ok && context.mounted) showMessage(context, l.saved);
                  },
            icon: const Icon(Icons.save_alt),
          ),
        ],
      ),
      body: SafeArea(
        child: loaded(
          context,
          (t) => ListView(
            padding: const EdgeInsets.all(16),
            children: [
              Text(l.diagnosticsPrivacy, style: Theme.of(context).textTheme.bodyMedium),
              const SizedBox(height: 12),
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(12),
                  child: SelectableText(
                    t,
                    key: const Key('diagnostics.text'),
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(fontFamily: 'monospace'),
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
