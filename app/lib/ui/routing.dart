import 'package:material_ui/material_ui.dart';

import '../core/kvn_core.dart';
import '../core/models.dart';
import '../l10n/app_localizations.dart';
import '../platform.dart';
import '../state/app_controller.dart';
import 'apps.dart';
import 'common.dart';
import 'format.dart';
import 'messages.dart';
import 'theme.dart';

// Split tunnelling by address (docs/M5.md, 11): the row on the connection
// screen and the screen "What goes through the VPN" of one connection —
// the mode, "my sites", imported lists, export and "check a site". The
// core keeps the settings on this device only, checks entries and limits,
// and restarts its engine in the same TUN when they change. On Android the
// screen leads to the per-app choice (apps.dart). Presets, lists by link
// and the network's rules are later steps of M5.
// Nothing here logs or reports the user's sites.

/// The short name of an effective mode for the connection screen.
String routingModeShort(AppLocalizations l, String mode) => switch (mode) {
  'except' => l.routingModeExceptShort,
  'only' => l.routingModeOnlyShort,
  _ => l.routingModeAllShort,
};

/// "through VPN" / "direct" for an action.
String routingActionWord(AppLocalizations l, String action) => action == 'direct' ? l.routingDirect : l.routingProxy;

/// "What goes through the VPN: Everything ›" under the network row of the
/// connection screen; opens the screen for the connection in use.
class RoutingRow extends StatelessWidget {
  const RoutingRow({super.key});

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    if (!app.routingAvailable) return const SizedBox.shrink();
    final l = context.l;
    final p = KvnTokens.of(context).palette;
    final sites = routingModeShort(l, app.routing?.shownMode ?? 'all');
    final apps = app.apps;
    final summary = app.appsBypass && apps != null ? l.routingWithApps(sites, appsModeShort(l, apps)) : sites;
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Card(
        child: InkWell(
          key: const Key('connection.routing'),
          borderRadius: BorderRadius.circular(kvnCardRadius),
          onTap: () => Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const RoutingScreen())),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
            child: Row(
              children: [
                Icon(Icons.alt_route, color: p.muted),
                const SizedBox(width: 12),
                Expanded(child: Text(l.routingRow(summary), style: Theme.of(context).textTheme.titleSmall)),
                Icon(Icons.chevron_right, color: p.muted),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// The screen "What goes through the VPN" of connection [accessId] (''
/// for the one in use).
class RoutingScreen extends StatefulWidget {
  const RoutingScreen({super.key, this.accessId = '', this.networkName = ''});

  final String accessId;

  /// The network's name ('' for the connection in use: from the profile).
  final String networkName;

  @override
  State<RoutingScreen> createState() => _RoutingScreenState();
}

class _RoutingScreenState extends State<RoutingScreen> with Loading<RoutingScreen, RoutingInfo> {
  bool _saving = false;
  final _checkCtl = TextEditingController();
  RoutingCheck? _check;
  Object? _checkError;
  bool _checking = false;

  @override
  Future<RoutingInfo> load() => AppScope.read(context).loadRouting(widget.accessId);

  @override
  void dispose() {
    _checkCtl.dispose();
    super.dispose();
  }

  /// Saves a change through the core and shows the result; returns the
  /// error (also shown as a message unless [quiet]) or null.
  Future<Object?> _save({
    String? mode,
    List<RoutingRule>? rules,
    List<Map<String, Object?>>? lists,
    bool quiet = false,
  }) async {
    final app = AppScope.read(context);
    setState(() => _saving = true);
    try {
      final r = await app.setRouting(widget.accessId, mode: mode, rules: rules, lists: lists);
      if (!mounted) return null;
      setState(() {
        data = r;
        error = null;
        // An earlier answer may no longer hold.
        _check = null;
        _checkError = null;
      });
      return null;
    } catch (e) {
      if (mounted && !quiet) showMessage(context, errorText(context.l, e));
      return e;
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  String get _networkName {
    if (widget.networkName.isNotEmpty) return widget.networkName;
    final p = AppScope.read(context).profile;
    if (p == null) return '';
    return p.clusterName.isNotEmpty ? p.clusterName : p.clusterId;
  }

  // --- "my sites" ---

  Future<void> _editEntry(RoutingInfo info, [int? index]) async {
    final old = index == null ? null : info.rules[index];
    final defaultAction = info.shownMode == 'only' ? 'proxy' : 'direct';
    await showDialog<void>(
      context: context,
      builder: (_) => _EntryDialog(
        initial: old,
        defaultAction: defaultAction,
        onSave: (rule) {
          final rules = [...info.rules];
          if (index == null) {
            rules.add(rule);
          } else {
            rules[index] = rule;
          }
          return _save(rules: rules, quiet: true);
        },
      ),
    );
  }

  Future<void> _deleteEntry(RoutingInfo info, int index) async {
    await _save(rules: [...info.rules]..removeAt(index));
  }

  // --- lists ---

  Future<void> _setList(RoutingInfo info, int index, {bool? enabled, String? action}) async {
    final lists = info.listsToSet();
    lists[index] = info.lists[index].toSet(enabled: enabled, action: action);
    await _save(lists: lists);
  }

  Future<void> _deleteList(RoutingInfo info, int index) async {
    final l = context.l;
    final ok = await confirm(
      context,
      title: l.routingListDeleteTitle(info.lists[index].name),
      text: l.routingListDeleteText,
      action: l.remove,
      destructive: true,
    );
    if (!ok || !mounted) return;
    await _save(lists: info.listsToSet()..removeAt(index));
  }

  /// A list ID not used by the connection yet.
  String _newListId(RoutingInfo info) {
    final used = {for (final x in info.lists) x.id};
    var n = info.lists.length + 1;
    while (used.contains('file-$n')) {
      n++;
    }
    return 'file-$n';
  }

  Future<void> _import(RoutingInfo info) async {
    final app = AppScope.read(context);
    final l = context.l;
    final max = info.maxFileBytes > 0 ? info.maxFileBytes : 8 << 20;
    final PickedFile? picked;
    try {
      picked = await app.platform.pickFile(maxBytes: max);
    } catch (_) {
      if (mounted) showMessage(context, l.routingImportNotText);
      return;
    }
    if (picked == null || !mounted) return;
    final text = picked.text;
    if (picked.kind == 'too_large') {
      showMessage(context, l.limitFile(formatBytes(l, max)));
      return;
    }
    if (picked.kind != 'text' || text == null) {
      showMessage(context, l.routingImportNotText);
      return;
    }
    final RoutingParse? preview = await runBusy(
      context,
      () async => RoutingParse.fromJson(await app.core.call('routing.parse', {'text': text})),
    );
    if (preview == null || !mounted) return;
    final choice = await showDialog<(String, String)>(
      context: context,
      builder: (_) => _ImportDialog(
        preview: preview,
        defaultName: l.routingImportNameDefault,
        defaultAction: info.shownMode == 'only' ? 'proxy' : 'direct',
      ),
    );
    if (choice == null || !mounted) return;
    final (name, action) = choice;
    final err = await _save(
      lists: [
        ...info.listsToSet(),
        {'id': _newListId(info), 'name': name, 'action': action, 'enabled': true, 'text': text},
      ],
    );
    if (err == null && mounted) showMessage(context, l.routingImported(name));
  }

  Future<void> _export(RoutingInfo info) async {
    final app = AppScope.read(context);
    final l = context.l;
    if (info.rules.isEmpty) {
      showMessage(context, l.routingExportEmpty);
      return;
    }
    final String? text = await runBusy(context, () async {
      final r = await app.core.call('routing.export', {if (widget.accessId.isNotEmpty) 'id': widget.accessId});
      return r['text'] as String? ?? '';
    });
    if (text == null || !mounted) return;
    await showDialog<void>(
      context: context,
      builder: (dialog) => AlertDialog(
        title: Text(l.routingExport),
        content: Text(l.routingExportText),
        actions: [
          TextButton(onPressed: () => Navigator.pop(dialog), child: Text(l.cancel)),
          TextButton(
            key: const Key('routing.export.share'),
            onPressed: () {
              Navigator.pop(dialog);
              app.platform.shareText(text, subject: 'kvn-my-sites.txt', title: l.share);
            },
            child: Text(l.share),
          ),
          FilledButton(
            key: const Key('routing.export.save'),
            onPressed: () async {
              Navigator.pop(dialog);
              final ok = await app.platform.saveText('kvn-my-sites.txt', text);
              if (ok && mounted) showMessage(context, l.saved);
            },
            child: Text(l.save),
          ),
        ],
      ),
    );
  }

  // --- check ---

  Future<void> _runCheck() async {
    final q = _checkCtl.text.trim();
    if (q.isEmpty) return;
    final app = AppScope.read(context);
    setState(() => _checking = true);
    try {
      final r = RoutingCheck.fromJson(
        await app.core.call('routing.check', {if (widget.accessId.isNotEmpty) 'id': widget.accessId, 'query': q}),
      );
      if (mounted) {
        setState(() {
          _check = r;
          _checkError = null;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _check = null;
          _checkError = e;
        });
      }
    } finally {
      if (mounted) setState(() => _checking = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final info = data;
    final damaged =
        info == null && error is CoreException && (error! as CoreException).code == ErrorCode.storageCorrupt;
    return Scaffold(
      appBar: AppBar(
        title: Text(l.routingTitle),
        actions: [
          if (info != null)
            PopupMenuButton<String>(
              key: const Key('routing.menu'),
              enabled: !_saving,
              onSelected: (v) => v == 'import' ? _import(info) : _export(info),
              itemBuilder: (_) => [
                PopupMenuItem(key: const Key('routing.import'), value: 'import', child: Text(l.routingImport)),
                PopupMenuItem(key: const Key('routing.export'), value: 'export', child: Text(l.routingExport)),
              ],
            ),
        ],
        bottom: _saving
            ? const PreferredSize(preferredSize: Size.fromHeight(2), child: LinearProgressIndicator(minHeight: 2))
            : null,
      ),
      body: SafeArea(
        child: damaged
            ? _DamagedPanel(
                saving: _saving,
                onReset: () => _save(mode: 'all', rules: const [], lists: const []),
              )
            : loaded(context, (info) => _content(context, info)),
      ),
    );
  }

  Widget _content(BuildContext context, RoutingInfo info) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final mode = info.shownMode;
    final muted = theme.textTheme.bodyMedium?.copyWith(color: p.muted);
    final name = _networkName;
    return ListView(
      padding: const EdgeInsets.symmetric(vertical: 8),
      children: [
        Constrained(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (name.isNotEmpty)
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
                  child: Text(l.routingFor(name), style: muted),
                ),
              SectionTitle(l.routingModeTitle),
              RadioGroup<String>(
                groupValue: mode,
                onChanged: (m) {
                  if (_saving || m == null || m == mode) return;
                  _save(mode: m);
                },
                child: Column(
                  children: [
                    for (final (value, title, text) in [
                      ('all', l.routingModeAll, l.routingModeAllText),
                      ('except', l.routingModeExcept, l.routingModeExceptText),
                      ('only', l.routingModeOnly, l.routingModeOnlyText),
                    ])
                      RadioListTile<String>(
                        key: Key('routing.mode.$value'),
                        value: value,
                        title: Text(title),
                        subtitle: Text(text),
                        isThreeLine: true,
                      ),
                  ],
                ),
              ),
              if (mode == 'all' && (info.rules.isNotEmpty || info.lists.isNotEmpty))
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 4, 16, 0),
                  child: Text(l.routingAllNote, key: const Key('routing.allNote'), style: muted),
                ),
              // Per app (Android): one setting for the whole phone.
              const AppsRow(),
              SectionTitle(l.routingMySites),
              if (info.rules.isEmpty)
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
                  child: Text(l.routingMySitesEmpty, style: muted),
                ),
              for (final (i, r) in info.rules.indexed)
                ListTile(
                  key: Key('routing.rule.$i'),
                  title: Text(r.entry, overflow: TextOverflow.ellipsis),
                  subtitle: Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: StatusChip(
                      label: routingActionWord(l, r.action),
                      tone: r.action == 'direct' ? Tone.warn : Tone.good,
                    ),
                  ),
                  onTap: _saving ? null : () => _editEntry(info, i),
                  trailing: PopupMenuButton<String>(
                    key: Key('routing.rule.$i.menu'),
                    enabled: !_saving,
                    onSelected: (v) => v == 'edit' ? _editEntry(info, i) : _deleteEntry(info, i),
                    itemBuilder: (_) => [
                      PopupMenuItem(value: 'edit', child: Text(l.routingEdit)),
                      PopupMenuItem(key: Key('routing.rule.$i.delete'), value: 'delete', child: Text(l.remove)),
                    ],
                  ),
                ),
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
                child: Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: OutlinedButton.icon(
                    key: const Key('routing.add'),
                    onPressed: _saving ? null : () => _editEntry(info),
                    icon: const Icon(Icons.add),
                    label: Text(l.routingAdd),
                  ),
                ),
              ),
              if (info.lists.isNotEmpty) ...[
                SectionTitle(l.routingLists),
                for (final (i, x) in info.lists.indexed) _listTile(context, info, i, x),
              ],
              SectionTitle(l.routingCheck),
              Padding(
                padding: const EdgeInsets.symmetric(horizontal: 16),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(
                      child: TextField(
                        key: const Key('routing.check.query'),
                        controller: _checkCtl,
                        keyboardType: TextInputType.url,
                        autocorrect: false,
                        textInputAction: TextInputAction.search,
                        decoration: InputDecoration(hintText: l.routingCheckHint),
                        onSubmitted: (_) => _runCheck(),
                      ),
                    ),
                    const SizedBox(width: 8),
                    FilledButton.tonal(
                      key: const Key('routing.check.run'),
                      onPressed: _checking ? null : _runCheck,
                      child: _checking ? const ButtonSpinner() : Text(l.routingCheckAction),
                    ),
                  ],
                ),
              ),
              if (_check != null || _checkError != null)
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
                  child: _CheckAnswer(check: _check, error: _checkError, mode: mode),
                ),
              const SizedBox(height: 24),
            ],
          ),
        ),
      ],
    );
  }

  Widget _listTile(BuildContext context, RoutingInfo info, int i, RoutingList x) {
    final l = context.l;
    final theme = Theme.of(context);
    final counts = [
      routingActionWord(l, x.action),
      if (x.domains > 0) l.routingListSites(x.domains),
      if (x.cidrs > 0) l.routingListAddresses(x.cidrs),
    ].join(' · ');
    final problem = x.enabled && !x.active && x.error.isNotEmpty
        ? (x.error.startsWith('limit_exceeded') ? l.routingListTooBig : l.routingListUnreadable)
        : null;
    return ListTile(
      key: Key('routing.list.$i'),
      title: Text(x.name.isNotEmpty ? x.name : x.id, overflow: TextOverflow.ellipsis),
      subtitle: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(counts),
          if (problem != null) Text(problem, style: TextStyle(color: theme.colorScheme.error)),
        ],
      ),
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Switch(
            key: Key('routing.list.$i.switch'),
            value: x.enabled,
            onChanged: _saving ? null : (v) => _setList(info, i, enabled: v),
          ),
          PopupMenuButton<String>(
            key: Key('routing.list.$i.menu'),
            enabled: !_saving,
            onSelected: (v) => switch (v) {
              'proxy' || 'direct' => _setList(info, i, action: v),
              _ => _deleteList(info, i),
            },
            itemBuilder: (_) => [
              if (x.action == 'direct')
                PopupMenuItem(value: 'proxy', child: Text(l.routingSetProxy))
              else
                PopupMenuItem(value: 'direct', child: Text(l.routingSetDirect)),
              PopupMenuItem(key: Key('routing.list.$i.delete'), value: 'delete', child: Text(l.remove)),
            ],
          ),
        ],
      ),
    );
  }
}

/// The settings file cannot be read: say so and offer to start over
/// (everything through the VPN, no sites, no lists).
class _DamagedPanel extends StatelessWidget {
  const _DamagedPanel({required this.saving, required this.onReset});

  final bool saving;
  final VoidCallback onReset;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 480),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const IconBadge(icon: Icons.warning_amber, size: 64),
              const SizedBox(height: 16),
              Text(l.routingDamaged, key: const Key('routing.damaged'), textAlign: TextAlign.center),
              const SizedBox(height: 16),
              FilledButton(
                key: const Key('routing.reset'),
                onPressed: saving ? null : onReset,
                child: Text(l.routingReset),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// The answer of "check a site" in plain words: where it goes, which
/// entry or list decided (by the name or by the address), and for a name
/// that matches nothing, that connections without a name go by address.
class _CheckAnswer extends StatelessWidget {
  const _CheckAnswer({required this.check, required this.error, required this.mode});

  final RoutingCheck? check;
  final Object? error;
  final String mode;

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final c = check;
    if (c == null) {
      final e = error;
      final text = e is CoreException && e.code == ErrorCode.badRequest ? l.routingCheckInvalid : errorText(l, e ?? '');
      return Text(
        text,
        key: const Key('routing.check.answer'),
        style: TextStyle(color: theme.colorScheme.error),
      );
    }
    final headline = switch (c.action) {
      'direct' => l.routingCheckDirect(c.query),
      'block' => l.routingCheckBlock(c.query),
      _ => l.routingCheckProxy(c.query),
    };
    final entry = c.entry.startsWith('domain:') ? c.entry.substring('domain:'.length) : c.entry;
    final list = c.name.isNotEmpty ? c.name : c.list;
    final lines = <String>[
      switch (c.via) {
        'lan' => l.routingCheckLan,
        'device_rule' => c.byName ? l.routingCheckRuleName(entry) : l.routingCheckRuleAddress(entry),
        'device_list' => c.byName ? l.routingCheckListName(list) : l.routingCheckListAddress(list),
        'network_list' => c.byName ? l.routingCheckNetworkListName(list) : l.routingCheckNetworkListAddress(list),
        _ when mode == 'all' => l.routingCheckAll,
        _ => l.routingCheckDefault,
      },
      if (c.kind == 'domain' && c.via == 'default' && mode != 'all') l.routingCheckNoName,
    ];
    final (bg, fg) = (c.action == 'direct' ? Tone.warn : Tone.good).colors(context);
    return Container(
      key: const Key('routing.check.answer'),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(color: bg, borderRadius: BorderRadius.circular(kvnChipRadius)),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(headline, style: theme.textTheme.titleSmall?.copyWith(color: fg)),
          for (final line in lines) ...[
            const SizedBox(height: 4),
            Text(line, style: theme.textTheme.bodyMedium?.copyWith(color: fg)),
          ],
        ],
      ),
    );
  }
}

/// Adds or changes a "my sites" entry. [onSave] saves through the core
/// and returns its error (a bad entry, a limit) or null; the dialog stays
/// open with the error until it saves.
class _EntryDialog extends StatefulWidget {
  const _EntryDialog({required this.initial, required this.defaultAction, required this.onSave});

  final RoutingRule? initial;
  final String defaultAction;
  final Future<Object?> Function(RoutingRule rule) onSave;

  @override
  State<_EntryDialog> createState() => _EntryDialogState();
}

class _EntryDialogState extends State<_EntryDialog> {
  late final _ctl = TextEditingController(text: widget.initial?.entry ?? '');
  late String _action = widget.initial?.action ?? widget.defaultAction;
  Object? _error;
  bool _saving = false;

  @override
  void dispose() {
    _ctl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final entry = _ctl.text.trim();
    if (entry.isEmpty || _saving) return;
    setState(() {
      _saving = true;
      _error = null;
    });
    final err = await widget.onSave(RoutingRule(entry: entry, action: _action));
    if (!mounted) return;
    if (err == null) {
      Navigator.pop(context);
      return;
    }
    setState(() {
      _saving = false;
      _error = err;
    });
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final e = _error;
    final message = e == null
        ? null
        : e is CoreException && e.code == ErrorCode.badRequest
        ? l.routingEntryInvalid
        : errorText(l, e);
    return AlertDialog(
      title: Text(widget.initial == null ? l.routingAdd : l.routingEntryEditTitle),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            TextField(
              key: const Key('routing.entry'),
              controller: _ctl,
              autofocus: true,
              autocorrect: false,
              keyboardType: TextInputType.url,
              decoration: InputDecoration(
                labelText: l.routingEntryLabel,
                hintText: l.routingEntryHint,
                helperText: l.routingEntryHelp,
                helperMaxLines: 3,
                errorText: message,
                errorMaxLines: 4,
              ),
              onChanged: (_) {
                if (_error != null) setState(() => _error = null);
              },
              onSubmitted: (_) => _submit(),
            ),
            if (e != null) ErrorDetails(error: e),
            const SizedBox(height: 16),
            SegmentedButton<String>(
              key: const Key('routing.entry.action'),
              segments: [
                ButtonSegment(value: 'proxy', label: Text(l.routingActionProxy)),
                ButtonSegment(value: 'direct', label: Text(l.routingActionDirect)),
              ],
              selected: {_action},
              onSelectionChanged: _saving ? null : (s) => setState(() => _action = s.first),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(onPressed: _saving ? null : () => Navigator.pop(context), child: Text(l.cancel)),
        FilledButton(
          key: const Key('routing.entry.save'),
          onPressed: _saving ? null : _submit,
          child: _saving ? const ButtonSpinner() : Text(l.save),
        ),
      ],
    );
  }
}

/// The preview of an imported file (routing.parse): its format, counts and
/// skipped lines; asks for the list's name and action. Pops (name,
/// action), or null.
class _ImportDialog extends StatefulWidget {
  const _ImportDialog({required this.preview, required this.defaultName, required this.defaultAction});

  final RoutingParse preview;
  final String defaultName;
  final String defaultAction;

  @override
  State<_ImportDialog> createState() => _ImportDialogState();
}

class _ImportDialogState extends State<_ImportDialog> {
  late final _name = TextEditingController(text: widget.defaultName);
  late String _action = widget.defaultAction;

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  String _format(AppLocalizations l, String f) => switch (f) {
    'domains' => l.routingFormatDomains,
    'cidrs' => l.routingFormatCidrs,
    'amnezia' => 'AmneziaVPN',
    'v2fly' => 'v2fly',
    _ => f,
  };

  void _submit() {
    final name = _name.text.trim();
    Navigator.pop(context, (name.isEmpty ? widget.defaultName : name, _action));
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final p = widget.preview;
    return AlertDialog(
      title: Text(l.routingImportTitle),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(l.routingImportFormat(_format(l, p.format)), key: const Key('routing.import.format')),
            const SizedBox(height: 4),
            Text(l.routingImportCounts(p.domains, p.cidrs), key: const Key('routing.import.counts')),
            if (p.skipped > 0) ...[
              const SizedBox(height: 4),
              Text(l.routingImportSkipped(p.skipped), key: const Key('routing.import.skipped')),
            ],
            if (p.includes > 0) ...[const SizedBox(height: 4), Text(l.routingImportIncludes(p.includes))],
            const SizedBox(height: 16),
            TextField(
              key: const Key('routing.import.name'),
              controller: _name,
              textCapitalization: TextCapitalization.sentences,
              maxLength: 100,
              decoration: InputDecoration(labelText: l.routingImportName),
            ),
            const SizedBox(height: 8),
            Text(l.routingImportAction, style: Theme.of(context).textTheme.labelLarge),
            const SizedBox(height: 8),
            SegmentedButton<String>(
              key: const Key('routing.import.action'),
              segments: [
                ButtonSegment(value: 'proxy', label: Text(l.routingActionProxy)),
                ButtonSegment(value: 'direct', label: Text(l.routingActionDirect)),
              ],
              selected: {_action},
              onSelectionChanged: (s) => setState(() => _action = s.first),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: Text(l.cancel)),
        FilledButton(key: const Key('routing.import.save'), onPressed: _submit, child: Text(l.routingImportSave)),
      ],
    );
  }
}
