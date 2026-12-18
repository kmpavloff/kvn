import 'dart:async';

import 'package:intl/intl.dart';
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
// the mode, ready-made lists (presets), "my sites", lists by link,
// imported lists, export, "update the lists" and "check a site". The core
// keeps the settings on this device only, checks entries and limits,
// downloads lists through the tunnel only, and restarts its engine in the
// same TUN when they change (on macOS the app hands the new rules to the
// VPN extension, which restarts its engine in the same utun). On Android
// the screen leads to the per-app choice (apps.dart); macOS has none
// (per-app VPN there needs device management, docs/M5.md 10.2). The
// network's rules (M5.4) come with the profile: the mode "as the network
// sets" (shown only when the network has rules) and a read-only section with the network's lists; the admin edits them
// on their own screen (network_rules.dart).
// Nothing here logs or reports the user's sites or links.

/// The presets in the order the screen shows them (the core applies them
/// in its own order: blocked before direct).
const _presetOrder = ['ru-direct', 'ru-direct-ip', 'ru-blocked', 'ru-blocked-full'];

/// A preset's title ([id] for one this app does not know).
String presetTitle(AppLocalizations l, String id) => switch (id) {
  'ru-direct' => l.routingPresetRuDirect,
  'ru-direct-ip' => l.routingPresetRuDirectIp,
  'ru-blocked' => l.routingPresetRuBlocked,
  'ru-blocked-full' => l.routingPresetRuBlockedFull,
  _ => id,
};

/// A preset's explanation ('' for one this app does not know).
String presetText(AppLocalizations l, String id) => switch (id) {
  'ru-direct' => l.routingPresetRuDirectText,
  'ru-direct-ip' => l.routingPresetRuDirectIpText,
  'ru-blocked' => l.routingPresetRuBlockedText,
  'ru-blocked-full' => l.routingPresetRuBlockedFullText,
  _ => '',
};

/// What a preset costs, always in view (null: nothing to say); [mac]:
/// the memory of the Mac's VPN module rather than of a phone.
String? presetNote(AppLocalizations l, RoutingPreset p, {bool mac = false}) => switch (p.id) {
  'ru-direct-ip' => l.routingPresetRuDirectIpNote,
  _ when p.heavy => mac ? l.routingPresetHeavyNoteMac : l.routingPresetHeavyNote,
  _ => null,
};

String _number(AppLocalizations l, int n) => NumberFormat.decimalPattern(l.localeName).format(n);

/// Why the last update of a downloaded list failed, in a few words.
String listFailureReason(AppLocalizations l, ListFailure f) {
  final lim = f.limit;
  return switch (f.code) {
    'server_unreachable' => l.routingFailNoServer,
    'url_refused' => l.routingFailUrl,
    'fetch_failed' => l.routingFailFetch,
    'list_invalid' => l.routingFailInvalid,
    'cancelled' => l.routingFailCancelled,
    'limit_exceeded' when lim?.what == 'file_bytes' => l.routingFailTooBig(formatBytes(l, lim!.max)),
    'limit_exceeded' when lim?.what == 'gzip_ratio' => l.routingFailRatio,
    'limit_exceeded' when lim != null => l.routingFailLimit(_number(l, lim.value), _number(l, lim.max)),
    _ => l.routingFailOther,
  };
}

/// Why an enabled list does not apply (null: it applies, or it is off,
/// or it is downloading).
String? _listProblem(AppLocalizations l, RoutingList x) {
  if (!x.enabled || x.active || x.error.isEmpty) return null;
  final lim = x.limit;
  final fail = x.updateError;
  return switch (x.error) {
    'limit_exceeded' when lim?.what == 'domains' => l.routingListTooBigSites(
      _number(l, lim!.value),
      _number(l, lim.max),
    ),
    'limit_exceeded' when lim?.what == 'cidrs' => l.routingListTooBigAddresses(
      _number(l, lim!.value),
      _number(l, lim.max),
    ),
    'limit_exceeded' when fail != null => l.routingListNotLoadedReason(listFailureReason(l, fail)),
    'limit_exceeded' => l.routingListTooBig,
    'not_loaded' when x.loading => null,
    'not_loaded' when fail != null => l.routingListNotLoadedReason(listFailureReason(l, fail)),
    'not_loaded' => l.routingListNotLoaded,
    'unknown_preset' => l.routingListUnknownPreset,
    'url_refused' => l.routingListUrlRefused,
    _ => l.routingListUnreadable,
  };
}

/// When a downloaded list's content was current, and whether its last
/// update failed (null for a file or nothing to say).
List<(String, Tone?)> _listState(AppLocalizations l, RoutingList x) {
  final out = <(String, Tone?)>[];
  if (x.loading) out.add((l.routingListLoading, null));
  final at = x.updatedAt;
  if (at != null && (x.active || !x.enabled || x.error.isEmpty)) {
    final date = formatDate(l, at);
    if (x.stale) {
      out.add((l.routingListStale(date), Tone.warn));
    } else {
      out.add((x.snapshot ? l.routingListSnapshot(date) : l.routingListUpdated(date), null));
    }
  }
  final fail = x.updateError;
  if (fail != null && x.enabled && x.active && !x.loading) {
    out.add((l.routingListUpdateFailed(listFailureReason(l, fail)), Tone.warn));
  }
  return out;
}

/// The short name of an effective mode for the connection screen.
String routingModeShort(AppLocalizations l, String mode) => switch (mode) {
  'except' => l.routingModeExceptShort,
  'only' => l.routingModeOnlyShort,
  _ => l.routingModeAllShort,
};

/// The full name of a mode (`all`, `except`, `only`).
String routingModeName(AppLocalizations l, String mode) => switch (mode) {
  'except' => l.routingModeExcept,
  'only' => l.routingModeOnly,
  _ => l.routingModeAll,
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
  StreamSubscription<CoreEvent>? _events;

  @override
  Future<RoutingInfo> load() => AppScope.read(context).loadRouting(widget.accessId);

  @override
  void initState() {
    super.initState();
    // Downloads of lists start and end in the background: their state
    // (and maybe the rules in force) follows.
    _events = AppScope.read(context).core.events.listen((e) {
      if (e.type != 'routing.updating' && e.type != 'routing.updated' && e.type != 'routing.changed') return;
      final id = e.data['id'];
      if (!mounted || _saving || (id is String && data != null && id != data!.id)) return;
      reload();
    });
  }

  @override
  void dispose() {
    _events?.cancel();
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
      builder: (_) => RoutingEntryDialog(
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
    final x = info.lists[index];
    final ok = await confirm(
      context,
      title: l.routingListDeleteTitle(x.name.isNotEmpty ? x.name : x.host),
      text: x.isUrl ? l.routingUrlDeleteText : l.routingListDeleteText,
      action: l.remove,
      destructive: true,
    );
    if (!ok || !mounted) return;
    await _save(lists: info.listsToSet()..removeAt(index));
  }

  /// A list ID not used by the connection yet.
  String _newListId(RoutingInfo info, [String prefix = 'file']) {
    final used = {for (final x in info.lists) x.id};
    var n = info.lists.where((x) => x.id.startsWith('$prefix-')).length + 1;
    while (used.contains('$prefix-$n')) {
      n++;
    }
    return '$prefix-$n';
  }

  // --- presets and lists by link ---

  /// Turns a preset on (added to the lists if it is not there) or off
  /// (kept with its copy).
  Future<void> _setPreset(RoutingInfo info, String id, bool on) async {
    final lists = info.listsToSet();
    final i = info.lists.indexWhere((x) => x.isPreset && x.preset == id);
    if (i >= 0) {
      lists[i] = info.lists[i].toSet(enabled: on);
    } else if (on) {
      lists.add({'preset': id, 'enabled': true});
    } else {
      return;
    }
    await _save(lists: lists);
  }

  Future<void> _showNotice() async {
    final app = AppScope.read(context);
    final l = context.l;
    final String? text = await runBusy(context, app.presetsNotice);
    if (text == null || !mounted) return;
    await showDialog<void>(
      context: context,
      builder: (dialog) => AlertDialog(
        title: Text(l.routingPresetsNotice),
        content: SingleChildScrollView(
          child: SelectableText(
            text,
            key: const Key('routing.notice.text'),
            style: Theme.of(context).textTheme.bodySmall?.copyWith(fontFamily: 'monospace'),
          ),
        ),
        actions: [TextButton(onPressed: () => Navigator.pop(dialog), child: Text(l.close))],
      ),
    );
  }

  Future<void> _addUrl(RoutingInfo info) async {
    final l = context.l;
    final id = _newListId(info, 'url');
    String? added;
    await showDialog<void>(
      context: context,
      builder: (_) => RoutingUrlDialog(
        defaultAction: info.shownMode == 'only' ? 'proxy' : 'direct',
        onSave: (name, url, action) async {
          final err = await _save(
            lists: [
              ...info.listsToSet(),
              {'id': id, 'name': ?name, 'url': url, 'action': action, 'enabled': true},
            ],
            quiet: true,
          );
          if (err == null) added = name ?? Uri.tryParse(url)?.host ?? url;
          return err;
        },
      ),
    );
    if (added != null && mounted) showMessage(context, l.routingUrlAdded(added!));
  }

  Future<void> _updateLists() async {
    final app = AppScope.read(context);
    final l = context.l;
    final res = await runBusy(context, () => app.updateLists(widget.accessId));
    if (res == null || !mounted) return;
    final failed = res.where((r) => r.error != null).toList();
    showMessage(
      context,
      res.isEmpty
          ? l.routingUpdateNothing
          : failed.isEmpty
          ? l.routingUpdateDone
          : l.routingUpdateSomeFailed(failed.length, res.length, listFailureReason(l, failed.first.error!)),
    );
    await reload();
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
              onSelected: (v) => switch (v) {
                'import' => _import(info),
                'url' => _addUrl(info),
                'update' => _updateLists(),
                _ => _export(info),
              },
              itemBuilder: (_) => [
                PopupMenuItem(key: const Key('routing.import'), value: 'import', child: Text(l.routingImport)),
                PopupMenuItem(key: const Key('routing.addUrl'), value: 'url', child: Text(l.routingUrlAdd)),
                if (info.presets.isNotEmpty || info.lists.any((x) => !x.isFile))
                  PopupMenuItem(key: const Key('routing.update'), value: 'update', child: Text(l.routingUpdate)),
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
    final selected = info.selectedMode;
    final net = info.network;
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
                groupValue: selected,
                onChanged: (m) {
                  if (_saving || m == null || m == selected) return;
                  _save(mode: m);
                },
                child: Column(
                  children: [
                    for (final (value, title, text) in [
                      ('all', l.routingModeAll, l.routingModeAllText),
                      ('except', l.routingModeExcept, l.routingModeExceptText),
                      ('only', l.routingModeOnly, l.routingModeOnlyText),
                      // Only when the network has rules (docs/M5.md, 11).
                      if (net != null)
                        (
                          'network',
                          l.routingModeNetwork,
                          net.mode.isEmpty
                              ? l.routingModeNetworkNone
                              : l.routingModeNetworkText(routingModeName(l, net.mode)),
                        ),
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
              if (info.networkUnreadable)
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 4, 16, 0),
                  child: Text(
                    l.routingNetworkUnreadable,
                    key: const Key('routing.network.unreadable'),
                    style: theme.textTheme.bodyMedium?.copyWith(color: p.warn),
                  ),
                ),
              if (mode == 'all' && (info.rules.isNotEmpty || info.lists.isNotEmpty))
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 4, 16, 0),
                  child: Text(l.routingAllNote, key: const Key('routing.allNote'), style: muted),
                ),
              // A mode with nothing to do says what would make it work.
              if (info.actionsKnown && (mode == 'except' && !info.actionDirect || mode == 'only' && !info.actionProxy))
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
                  child: Text(
                    mode == 'except' ? l.routingHintExcept : l.routingHintOnly,
                    key: const Key('routing.hint'),
                    style: theme.textTheme.bodyMedium?.copyWith(color: p.warn),
                  ),
                ),
              // Per app (Android): one setting for the whole phone.
              const AppsRow(),
              if (net != null) ..._networkSection(context, net, mode),
              if (info.presets.isNotEmpty) ...[
                SectionTitle(l.routingPresets),
                for (final preset in _shownPresets(info)) _presetTile(context, info, preset, mode),
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 8),
                  child: Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: TextButton(
                      key: const Key('routing.notice'),
                      onPressed: _showNotice,
                      child: Text(l.routingPresetsNotice),
                    ),
                  ),
                ),
              ],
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
              SectionTitle(l.routingUrlLists),
              if (!info.lists.any((x) => x.isUrl))
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
                  child: Text(l.routingUrlListsEmpty, style: muted),
                ),
              for (final (i, x) in info.lists.indexed)
                if (x.isUrl) _listTile(context, info, i, x),
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
                child: Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: OutlinedButton.icon(
                    key: const Key('routing.url.add'),
                    onPressed: _saving ? null : () => _addUrl(info),
                    icon: const Icon(Icons.link),
                    label: Text(l.routingUrlAdd),
                  ),
                ),
              ),
              if (info.lists.any((x) => x.isFile)) ...[
                SectionTitle(l.routingLists),
                for (final (i, x) in info.lists.indexed)
                  if (x.isFile) _listTile(context, info, i, x),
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

  /// The network's rules, read-only: each list marked "from the network",
  /// with what it holds and whether it applies, and what the person can do
  /// about them (choose "everything through the VPN").
  List<Widget> _networkSection(BuildContext context, RoutingNetwork net, String mode) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final muted = theme.textTheme.bodyMedium?.copyWith(color: p.muted);
    return [
      SectionTitle(l.routingNetworkTitle),
      Padding(
        padding: const EdgeInsets.fromLTRB(16, 0, 16, 4),
        child: Text(l.routingNetworkExplain, key: const Key('routing.network.explain'), style: muted),
      ),
      if (mode == 'all' && net.lists.isNotEmpty)
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 4, 16, 4),
          child: Text(
            l.routingNetworkOff,
            key: const Key('routing.network.off'),
            style: theme.textTheme.bodyMedium?.copyWith(color: p.warn),
          ),
        ),
      if (net.lists.isEmpty)
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
          child: Text(l.routingNetworkNoLists, style: muted),
        ),
      for (final (i, x) in net.lists.indexed) _networkTile(context, i, x),
    ];
  }

  Widget _networkTile(BuildContext context, int i, RoutingList x) {
    final l = context.l;
    final p = KvnTokens.of(context).palette;
    final title = x.isPreset ? presetTitle(l, x.preset) : (x.name.isNotEmpty ? x.name : (x.isUrl ? x.host : x.id));
    final counts = [
      routingActionWord(l, x.action),
      if (x.domains > 0) l.routingListSites(x.domains),
      if (x.cidrs > 0) l.routingListAddresses(x.cidrs),
    ].join(' · ');
    const shown = 5;
    final entries = x.entries.take(shown).join(', ');
    final more = x.entries.length - shown;
    return ListTile(
      key: Key('routing.network.$i'),
      title: Text(title, overflow: TextOverflow.ellipsis),
      subtitle: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (x.isUrl && x.host != title) Text(x.host, overflow: TextOverflow.ellipsis),
          Text(counts),
          if (entries.isNotEmpty)
            Text(
              more > 0 ? '$entries ${l.routingNetworkMore(more)}' : entries,
              style: TextStyle(color: p.muted),
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
            ),
          _stateLines(context, x.isInline ? const [] : _listState(l, x), _listProblem(l, x)),
        ],
      ),
      trailing: StatusChip(label: l.routingNetworkFrom, tone: Tone.neutral),
    );
  }

  /// The presets of the catalogue in the screen's order (any this app
  /// does not know at the end).
  List<RoutingPreset> _shownPresets(RoutingInfo info) {
    int rank(RoutingPreset p) {
      final i = _presetOrder.indexOf(p.id);
      return i < 0 ? _presetOrder.length : i;
    }

    return [...info.presets]..sort((a, b) => rank(a) - rank(b));
  }

  Widget _stateLines(BuildContext context, List<(String, Tone?)> lines, String? problem) {
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        for (final (text, tone) in lines) Text(text, style: TextStyle(color: tone == Tone.warn ? p.warn : p.muted)),
        if (problem != null) Text(problem, style: TextStyle(color: theme.colorScheme.error)),
      ],
    );
  }

  Widget _presetTile(BuildContext context, RoutingInfo info, RoutingPreset preset, String mode) {
    final l = context.l;
    final p = KvnTokens.of(context).palette;
    final x = info.presetList(preset.id);
    final on = x?.enabled ?? false;
    final domains = x != null && (x.domains + x.cidrs > 0) ? x.domains : preset.domains;
    final cidrs = x != null && (x.domains + x.cidrs > 0) ? x.cidrs : preset.cidrs;
    // The explanation says where it goes; the counts only what it holds.
    final counts = [
      if (domains > 0) l.routingListSites(domains),
      if (cidrs > 0) l.routingListAddresses(cidrs),
    ].join(' · ');
    final lines = <(String, Tone?)>[];
    if (x != null) {
      lines.addAll(_listState(l, x));
    } else if (preset.snapshotAt != null) {
      lines.add((l.routingListSnapshot(formatDate(l, preset.snapshotAt!)), null));
    }
    final text = presetText(l, preset.id);
    final note = presetNote(l, preset, mac: AppScope.read(context).info?.platform == 'macos');
    return ListTile(
      key: Key('routing.preset.${preset.id}'),
      isThreeLine: true,
      title: Text(presetTitle(l, preset.id)),
      subtitle: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (text.isNotEmpty) Text(text),
          if (counts.isNotEmpty) Text(counts, style: TextStyle(color: p.muted)),
          if (note != null)
            Padding(
              padding: const EdgeInsets.only(top: 2),
              child: Text(
                note,
                key: Key('routing.preset.${preset.id}.note'),
                style: TextStyle(color: preset.heavy ? p.warn : p.muted),
              ),
            ),
          if (on || lines.isNotEmpty)
            _stateLines(context, on ? lines : const [], x == null ? null : _listProblem(l, x)),
        ],
      ),
      trailing: Switch(
        key: Key('routing.preset.${preset.id}.switch'),
        value: on,
        onChanged: _saving ? null : (v) => _setPreset(info, preset.id, v),
      ),
    );
  }

  Widget _listTile(BuildContext context, RoutingInfo info, int i, RoutingList x) {
    final l = context.l;
    final counts = [
      routingActionWord(l, x.action),
      if (x.domains > 0) l.routingListSites(x.domains),
      if (x.cidrs > 0) l.routingListAddresses(x.cidrs),
    ].join(' · ');
    final problem = _listProblem(l, x);
    final title = x.name.isNotEmpty ? x.name : (x.isUrl ? x.host : x.id);
    return ListTile(
      key: Key('routing.list.$i'),
      title: Text(title, overflow: TextOverflow.ellipsis),
      subtitle: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (x.isUrl && x.host != title) Text(x.host, overflow: TextOverflow.ellipsis),
          Text(counts),
          if (x.isUrl && x.enabled)
            _stateLines(context, _listState(l, x), problem)
          else if (problem != null)
            _stateLines(context, const [], problem),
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
    final preset = presetTitle(l, c.preset);
    final lines = <String>[
      switch (c.via) {
        'lan' => l.routingCheckLan,
        'device_rule' => c.byName ? l.routingCheckRuleName(entry) : l.routingCheckRuleAddress(entry),
        'device_list' when c.preset.isNotEmpty =>
          c.byName ? l.routingCheckPresetName(preset) : l.routingCheckPresetAddress(preset),
        'device_list' => c.byName ? l.routingCheckListName(list) : l.routingCheckListAddress(list),
        'network_list' when c.preset.isNotEmpty =>
          c.byName ? l.routingCheckNetworkPresetName(preset) : l.routingCheckNetworkPresetAddress(preset),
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
class RoutingEntryDialog extends StatefulWidget {
  const RoutingEntryDialog({super.key, required this.initial, required this.defaultAction, required this.onSave});

  final RoutingRule? initial;
  final String defaultAction;
  final Future<Object?> Function(RoutingRule rule) onSave;

  @override
  State<RoutingEntryDialog> createState() => _RoutingEntryDialogState();
}

class _RoutingEntryDialogState extends State<RoutingEntryDialog> {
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

/// Adds a list by link: its link, an optional name and what to do with
/// it. [onSave] saves through the core and returns its error (a link that
/// will not do, a limit) or null; the dialog stays open with the error.
class RoutingUrlDialog extends StatefulWidget {
  const RoutingUrlDialog({super.key, required this.defaultAction, required this.onSave});

  final String defaultAction;
  final Future<Object?> Function(String? name, String url, String action) onSave;

  @override
  State<RoutingUrlDialog> createState() => _RoutingUrlDialogState();
}

class _RoutingUrlDialogState extends State<RoutingUrlDialog> {
  final _url = TextEditingController();
  final _name = TextEditingController();
  late String _action = widget.defaultAction;
  Object? _error;
  bool _saving = false;

  @override
  void dispose() {
    _url.dispose();
    _name.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    var url = _url.text.trim();
    if (url.isEmpty || _saving) return;
    // A link typed without its scheme: https is the only one allowed.
    if (!url.contains('://')) url = 'https://$url';
    final name = _name.text.trim();
    setState(() {
      _saving = true;
      _error = null;
    });
    final err = await widget.onSave(name.isEmpty ? null : name, url, _action);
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
    final message = e == null ? null : errorText(l, e);
    return AlertDialog(
      title: Text(l.routingUrlAdd),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            TextField(
              key: const Key('routing.url'),
              controller: _url,
              autofocus: true,
              autocorrect: false,
              keyboardType: TextInputType.url,
              decoration: InputDecoration(
                labelText: l.routingUrlLabel,
                hintText: l.routingUrlHint,
                helperText: l.routingUrlHelp,
                helperMaxLines: 4,
                errorText: message,
                errorMaxLines: 4,
              ),
              onChanged: (_) {
                if (_error != null) setState(() => _error = null);
              },
            ),
            const SizedBox(height: 12),
            TextField(
              key: const Key('routing.url.name'),
              controller: _name,
              textCapitalization: TextCapitalization.sentences,
              maxLength: 100,
              decoration: InputDecoration(labelText: l.routingUrlName),
            ),
            Text(l.routingImportAction, style: Theme.of(context).textTheme.labelLarge),
            const SizedBox(height: 8),
            SegmentedButton<String>(
              key: const Key('routing.url.action'),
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
          key: const Key('routing.url.save'),
          onPressed: _saving ? null : _submit,
          child: _saving ? const ButtonSpinner() : Text(l.routingImportSave),
        ),
      ],
    );
  }
}
