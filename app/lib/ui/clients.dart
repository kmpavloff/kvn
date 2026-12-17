import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../state/app_controller.dart';
import 'accept_invite.dart';
import 'add_server.dart';
import 'admin_common.dart';
import 'client_detail.dart';
import 'connect_self.dart';
import 'common.dart';
import 'format.dart';
import 'messages.dart';
import 'theme.dart';

/// People of the cluster (client.list) with traffic and status; the
/// network's name under the title, "Connect this device" while this
/// device does not use the network, and an invitation reachable from here
/// (issue #16).
class ClientsScreen extends StatefulWidget {
  const ClientsScreen({super.key});

  @override
  State<ClientsScreen> createState() => _ClientsScreenState();
}

class _ClientsScreenState extends State<ClientsScreen> with Loading<ClientsScreen, List<ClientInfo>> {
  @override
  Future<List<ClientInfo>> load() async => ClientInfo.listFrom(await AppScope.read(context).core.call('client.list'));

  Future<void> _add() async {
    final created = await Navigator.push<ClientInfo>(
      context,
      MaterialPageRoute(builder: (_) => const AddClientScreen()),
    );
    await reload();
    if (created != null && mounted) await _open(created.id, created.name);
  }

  Future<void> _open(String id, String name) async {
    await Navigator.push(
      context,
      MaterialPageRoute<void>(
        builder: (_) => ClientDetailScreen(clientId: id, name: name),
      ),
    );
    await reload();
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final app = AppScope.of(context);
    final noServers = (app.cluster?.servers ?? 0) == 0;
    return Scaffold(
      appBar: AppBar(
        title: NetworkTitle(title: l.navClients),
        actions: [
          IconButton(
            key: const Key('clients.invite'),
            tooltip: l.welcomeHaveInvite,
            onPressed: () =>
                Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const AcceptInviteScreen())),
            icon: const Icon(Icons.qr_code_scanner),
          ),
          IconButton(tooltip: l.refresh, onPressed: loading ? null : reload, icon: const Icon(Icons.refresh)),
        ],
      ),
      floatingActionButton: (data?.isNotEmpty ?? false)
          ? FloatingActionButton.extended(
              heroTag: 'fab.clients',
              key: const Key('clients.add'),
              onPressed: _add,
              icon: const Icon(Icons.person_add_alt),
              label: Text(l.clientAdd),
            )
          : null,
      body: SafeArea(
        child: Column(
          children: [
            if (app.adminAccessLost)
              const Padding(
                padding: EdgeInsets.fromLTRB(16, 8, 16, 0),
                child: Constrained(child: LostAccessCard()),
              ),
            if (app.canConnectSelf)
              const Padding(
                padding: EdgeInsets.fromLTRB(16, 8, 16, 0),
                child: Constrained(child: ConnectSelfCard()),
              ),
            Constrained(
              child: OverwriteNotes(
                padding: const EdgeInsets.fromLTRB(20, 8, 20, 0),
                test: (n) => n.kind == 'client' || n.kind == 'policy' || n.kind == 'device',
              ),
            ),
            if (noServers)
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
                child: Constrained(
                  child: Card(
                    color: KvnTokens.of(context).palette.accentSoft,
                    child: ListTile(
                      iconColor: KvnTokens.of(context).palette.onAccentSoft,
                      textColor: KvnTokens.of(context).palette.onAccentSoft,
                      leading: const Icon(Icons.info_outline),
                      title: Text(l.clientsNoServerTitle),
                      subtitle: Text(l.clientsNoServerText),
                      trailing: TextButton(
                        onPressed: () async {
                          await Navigator.push(
                            context,
                            MaterialPageRoute<void>(builder: (_) => const AddServerScreen()),
                          );
                          await reload();
                        },
                        child: Text(l.serverAddTitle),
                      ),
                    ),
                  ),
                ),
              ),
            Expanded(
              child: loaded(
                context,
                (clients) => clients.isEmpty
                    ? EmptyState(
                        icon: Icons.people_outline,
                        title: l.clientsEmptyTitle,
                        text: l.clientsEmptyText,
                        action: FilledButton.icon(
                          key: const Key('clients.addFirst'),
                          onPressed: _add,
                          icon: const Icon(Icons.person_add_alt),
                          label: Text(l.clientAdd),
                        ),
                      )
                    : RefreshIndicator(
                        onRefresh: reload,
                        child: ListView(
                          padding: const EdgeInsets.fromLTRB(16, 8, 16, 96),
                          children: [
                            for (final c in clients)
                              Constrained(
                                child: _ClientTile(client: c, onTap: () => _open(c.id, c.name)),
                              ),
                          ],
                        ),
                      ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _ClientTile extends StatelessWidget {
  const _ClientTile({required this.client, required this.onTap});

  final ClientInfo client;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final p = KvnTokens.of(context).palette;
    final c = client;
    final traffic = c.quotaBytes > 0
        ? l.trafficOfQuota(formatBytes(l, c.usedBytes), formatBytes(l, c.quotaBytes))
        : l.trafficUsed(formatBytes(l, c.usedBytes));
    return Card(
      margin: const EdgeInsets.only(bottom: 8),
      clipBehavior: Clip.antiAlias,
      child: ListTile(
        key: Key('client.${c.name}'),
        onTap: onTap,
        leading: CircleAvatar(
          backgroundColor: p.accentSoft,
          foregroundColor: p.onAccentSoft,
          child: Text(
            c.name.isEmpty ? '?' : c.name.characters.first.toUpperCase(),
            style: Theme.of(context).textTheme.titleMedium?.copyWith(color: p.onAccentSoft),
          ),
        ),
        // The status next to the name keeps the whole width for the
        // traffic line.
        title: Row(
          children: [
            Flexible(child: Text(c.name, overflow: TextOverflow.ellipsis)),
            if (c.status != 'active') ...[
              const SizedBox(width: 8),
              StatusChip(label: clientStatusText(l, c.status), tone: clientTone(c.status)),
            ],
          ],
        ),
        subtitle: Text('${l.devicesCount(c.devices)} · $traffic'),
        contentPadding: const EdgeInsets.fromLTRB(16, 6, 8, 6),
        trailing: const Icon(Icons.chevron_right),
      ),
    );
  }
}

/// Limits of a client: monthly quota, expiry, device limit.
class PolicyValues {
  const PolicyValues({this.quotaGb, this.expiresAt, this.maxDevices = 0});

  /// Null: no quota.
  final double? quotaGb;

  /// Null: no expiry.
  final DateTime? expiresAt;

  /// 0: no limit.
  final int maxDevices;

  int get quotaBytes => quotaGb == null ? 0 : (quotaGb! * 1e9).round();

  /// The request fields of client.add / client.set.
  Map<String, Object?> toRequest({required bool clearExpiry}) => {
    'quota_bytes': quotaBytes,
    if (expiresAt != null)
      'expires_at':
          '${expiresAt!.year.toString().padLeft(4, '0')}-${expiresAt!.month.toString().padLeft(2, '0')}-${expiresAt!.day.toString().padLeft(2, '0')}'
    else if (clearExpiry)
      'expires_at': 'none',
    'max_devices': maxDevices,
  };
}

/// Fields for [PolicyValues], used when adding and when editing.
class PolicyFields extends StatefulWidget {
  const PolicyFields({super.key, required this.initial, required this.onChanged});

  final PolicyValues initial;
  final ValueChanged<PolicyValues> onChanged;

  @override
  State<PolicyFields> createState() => _PolicyFieldsState();
}

class _PolicyFieldsState extends State<PolicyFields> {
  late final _quota = TextEditingController(text: _num(widget.initial.quotaGb));
  late final _devices = TextEditingController(
    text: widget.initial.maxDevices == 0 ? '' : '${widget.initial.maxDevices}',
  );
  late DateTime? _expires = widget.initial.expiresAt;

  static String _num(double? v) => v == null ? '' : (v == v.roundToDouble() ? v.toStringAsFixed(0) : '$v');

  @override
  void dispose() {
    _quota.dispose();
    _devices.dispose();
    super.dispose();
  }

  void _emit() {
    final q = double.tryParse(_quota.text.trim().replaceAll(',', '.'));
    widget.onChanged(
      PolicyValues(
        quotaGb: q == null || q <= 0 ? null : q,
        expiresAt: _expires,
        maxDevices: int.tryParse(_devices.text.trim()) ?? 0,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        TextField(
          key: const Key('policy.quota'),
          controller: _quota,
          keyboardType: const TextInputType.numberWithOptions(decimal: true),
          inputFormatters: [FilteringTextInputFormatter.allow(RegExp(r'[0-9.,]'))],
          decoration: InputDecoration(
            labelText: l.policyQuota,
            suffixText: l.unitGB,
            helperText: l.policyQuotaHelp,
            helperMaxLines: 2,
          ),
          onChanged: (_) => _emit(),
        ),
        const SizedBox(height: 16),
        TextField(
          key: const Key('policy.devices'),
          controller: _devices,
          keyboardType: TextInputType.number,
          inputFormatters: [FilteringTextInputFormatter.digitsOnly],
          decoration: InputDecoration(
            labelText: l.policyDevices,
            hintText: l.policyDevicesHint,
            helperText: l.policyDevicesHelp,
            helperMaxLines: 2,
          ),
          onChanged: (_) => _emit(),
        ),
        const SizedBox(height: 16),
        InputDecorator(
          decoration: InputDecoration(labelText: l.policyExpiry, helperText: l.policyExpiryHelp),
          child: Row(
            children: [
              Expanded(child: Text(_expires == null ? l.noExpiry : formatDate(l, _expires!))),
              TextButton(
                onPressed: () async {
                  final now = DateTime.now();
                  final picked = await showDatePicker(
                    context: context,
                    initialDate: _expires ?? now.add(const Duration(days: 30)),
                    firstDate: now,
                    lastDate: DateTime(now.year + 10),
                  );
                  if (picked != null) {
                    setState(() => _expires = picked);
                    _emit();
                  }
                },
                child: Text(l.policyPickDate),
              ),
              if (_expires != null)
                IconButton(
                  tooltip: l.noExpiry,
                  onPressed: () {
                    setState(() => _expires = null);
                    _emit();
                  },
                  icon: const Icon(Icons.clear),
                ),
            ],
          ),
        ),
      ],
    );
  }
}

/// A new person: name and optional limits (client.add).
class AddClientScreen extends StatefulWidget {
  const AddClientScreen({super.key});

  @override
  State<AddClientScreen> createState() => _AddClientScreenState();
}

class _AddClientScreenState extends State<AddClientScreen> {
  final _name = TextEditingController();
  PolicyValues _policy = const PolicyValues();
  Object? _error;
  bool _busy = false;

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  Future<void> _create() async {
    final l = context.l;
    if (_name.text.trim().isEmpty) {
      setState(() => _error = null);
      showMessage(context, l.clientNameRequired);
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    final app = AppScope.read(context);
    try {
      final r = await app.core.call('client.add', {
        'name': _name.text.trim(),
        ..._policy.toRequest(clearExpiry: false),
      });
      await app.reloadCluster();
      if (!mounted) return;
      Navigator.pop(context, ClientInfo.fromJson(r));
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
      appBar: AppBar(title: Text(l.clientAdd)),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Constrained(
            maxWidth: 560,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(l.clientAddIntro, style: Theme.of(context).textTheme.bodyLarge),
                const SizedBox(height: 24),
                TextField(
                  key: const Key('client.name'),
                  controller: _name,
                  textCapitalization: TextCapitalization.words,
                  decoration: InputDecoration(labelText: l.clientName, hintText: l.clientNameHint),
                ),
                SectionTitle(l.policyTitle),
                PolicyFields(initial: _policy, onChanged: (p) => _policy = p),
                if (_error != null) ...[const SizedBox(height: 16), InlineError(error: _error!)],
                const SizedBox(height: 24),
                FilledButton(
                  key: const Key('client.create'),
                  onPressed: _busy ? null : _create,
                  child: _busy ? const ButtonSpinner() : Text(l.clientCreate),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
