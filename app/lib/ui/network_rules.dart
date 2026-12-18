import 'package:material_ui/material_ui.dart';

import '../core/errors.dart';
import '../core/kvn_core.dart';
import '../core/models.dart';
import '../state/app_controller.dart';
import 'common.dart';
import 'format.dart';
import 'messages.dart';
import 'routing.dart';
import 'theme.dart';

// The network's rules for all its devices (docs/M5.md 4 and 11; step
// M5.4), for an admin of the active network: the mode for devices that
// follow the network, ready-made lists, sites and addresses, lists by
// link. Every change is a new version of the network's signed `routing`
// record (cluster.routing_set), delivered to the servers; devices get it
// with their next profile update and can override it on their own device.
//
// Sites and addresses are kept as at most two inline lists of the record,
// `sites-proxy` (first, so that an exception "through the VPN" wins) and
// `sites-direct`; other inline lists (e.g. made with the CLI) are shown as
// they are and can only be removed here. The order of the other lists is
// kept; devices apply ready-made lists after the others in their own order
// (blocked before direct), whatever the order here.

const _sitesProxy = 'sites-proxy';
const _sitesDirect = 'sites-direct';

bool _isSites(NetworkRuleList x) => x.isInline && (x.id == _sitesProxy || x.id == _sitesDirect);

/// "Settings → Rules for all devices" of the active network.
class NetworkRulesScreen extends StatefulWidget {
  const NetworkRulesScreen({super.key});

  @override
  State<NetworkRulesScreen> createState() => _NetworkRulesScreenState();
}

class _NetworkRulesScreenState extends State<NetworkRulesScreen> with Loading<NetworkRulesScreen, NetworkRules> {
  bool _saving = false;

  /// The last save's delivery: (delivered, servers).
  (int, int)? _delivery;

  @override
  Future<NetworkRules> load() => AppScope.read(context).loadNetworkRules();

  /// Saves a change and shows where it landed; returns the error (shown as
  /// a message unless [quiet]) or null.
  Future<Object?> _save({
    String? mode,
    List<Map<String, Object?>>? lists,
    bool clear = false,
    bool quiet = false,
  }) async {
    final app = AppScope.read(context);
    final l = context.l;
    setState(() => _saving = true);
    try {
      final r = await app.setNetworkRules(mode: mode, lists: lists, clear: clear);
      if (!mounted) return null;
      setState(() {
        data = r;
        error = null;
        if (r.delivered != null && r.deliveryServers > 0) _delivery = (r.delivered!, r.deliveryServers);
      });
      if (clear) showMessage(context, l.netRulesCleared);
      return null;
    } catch (e) {
      if (!mounted) return e;
      // Saved locally, sent with the next command: show the state as it is.
      if (e is CoreException && e.code == ErrorCode.notDelivered) {
        showMessage(context, errorText(l, e));
        setState(() => _delivery = null);
        try {
          final r = await app.loadNetworkRules();
          if (mounted) setState(() => data = r);
        } catch (_) {}
        return null;
      }
      if (!quiet) showMessage(context, errorText(l, e));
      return e;
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  List<RoutingRule> _sites(NetworkRules r) => [
    for (final x in r.lists)
      if (_isSites(x))
        for (final e in x.entries) RoutingRule(entry: e, action: x.action),
  ];

  /// The lists to save: the sites first (as at most two inline lists),
  /// then the others in their order.
  List<Map<String, Object?>> _lists(List<NetworkRuleList> others, List<RoutingRule> sites) {
    final l = context.l;
    final proxy = [
      for (final s in sites)
        if (s.action == 'proxy') s.entry,
    ];
    final direct = [
      for (final s in sites)
        if (s.action != 'proxy') s.entry,
    ];
    return [
      if (proxy.isNotEmpty)
        NetworkRuleList(
          id: _sitesProxy,
          name: l.netRulesSitesProxyName,
          action: 'proxy',
          source: 'inline',
          entries: proxy,
        ).toSet(),
      if (direct.isNotEmpty)
        NetworkRuleList(
          id: _sitesDirect,
          name: l.netRulesSitesDirectName,
          action: 'direct',
          source: 'inline',
          entries: direct,
        ).toSet(),
      for (final x in others)
        if (!_isSites(x)) x.toSet(),
    ];
  }

  Future<Object?> _saveSites(NetworkRules r, List<RoutingRule> sites, {bool quiet = false}) =>
      _save(lists: _lists(r.lists, sites), quiet: quiet);

  Future<void> _editSite(NetworkRules r, [int? index]) async {
    final sites = _sites(r);
    final old = index == null ? null : sites[index];
    await showDialog<void>(
      context: context,
      builder: (_) => RoutingEntryDialog(
        initial: old,
        defaultAction: r.mode == 'only' ? 'proxy' : 'direct',
        onSave: (rule) {
          final next = [...sites];
          if (index == null) {
            next.add(rule);
          } else {
            next[index] = rule;
          }
          return _saveSites(r, next, quiet: true);
        },
      ),
    );
  }

  Future<void> _setPreset(NetworkRules r, RoutingPreset preset, bool on) async {
    final others = [
      for (final x in r.lists)
        if (!(x.isPreset && x.preset == preset.id)) x,
    ];
    if (on) {
      others.add(NetworkRuleList(id: preset.id, action: preset.action, source: 'preset', preset: preset.id));
    }
    await _save(lists: _lists(others, _sites(r)));
  }

  Future<void> _removeList(NetworkRules r, NetworkRuleList x) async {
    final l = context.l;
    final ok = await confirm(
      context,
      title: l.netRulesUrlDelete,
      text: x.name.isNotEmpty ? x.name : (x.isUrl ? x.host : x.id),
      action: l.remove,
      destructive: true,
    );
    if (!ok || !mounted) return;
    await _save(
      lists: _lists([
        for (final y in r.lists)
          if (!identical(y, x)) y,
      ], _sites(r)),
    );
  }

  Future<void> _addUrl(NetworkRules r) async {
    final used = {for (final x in r.lists) x.id};
    var n = 1;
    while (used.contains('url-$n')) {
      n++;
    }
    final id = 'url-$n';
    await showDialog<void>(
      context: context,
      builder: (_) => RoutingUrlDialog(
        defaultAction: r.mode == 'only' ? 'proxy' : 'direct',
        onSave: (name, url, action) => _save(
          lists: _lists([
            ...r.lists,
            NetworkRuleList(id: id, name: name ?? '', action: action, source: 'url', url: url),
          ], _sites(r)),
          quiet: true,
        ),
      ),
    );
  }

  Future<void> _clear() async {
    final l = context.l;
    final ok = await confirm(
      context,
      title: l.netRulesClearTitle,
      text: l.netRulesClearText,
      action: l.netRulesClear,
      destructive: true,
    );
    if (!ok || !mounted) return;
    await _save(clear: true);
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return Scaffold(
      appBar: AppBar(
        title: Text(l.settingsNetworkRules),
        bottom: _saving || (loading && data != null)
            ? const PreferredSize(preferredSize: Size.fromHeight(2), child: LinearProgressIndicator(minHeight: 2))
            : null,
      ),
      body: SafeArea(child: loaded(context, (r) => _content(context, r))),
    );
  }

  Widget _content(BuildContext context, NetworkRules r) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final muted = theme.textTheme.bodyMedium?.copyWith(color: p.muted);
    final warn = theme.textTheme.bodyMedium?.copyWith(color: p.warn);
    final sites = _sites(r);
    final urls = [
      for (final x in r.lists)
        if (x.isUrl) x,
    ];
    final others = [
      for (final x in r.lists)
        if (x.isInline && !_isSites(x)) x,
    ];
    final delivery = _delivery;
    return ListView(
      padding: const EdgeInsets.symmetric(vertical: 8),
      children: [
        Constrained(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
                child: Text(l.netRulesIntro, key: const Key('netrules.intro'), style: muted),
              ),
              if (delivery != null)
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
                  child: Text(
                    l.netRulesSaved(delivery.$1, delivery.$2),
                    key: const Key('netrules.delivery'),
                    style: theme.textTheme.titleSmall,
                  ),
                ),
              if (r.lacking.isNotEmpty)
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
                  child: Text(l.netRulesLacking(r.lacking.join(', ')), key: const Key('netrules.lacking'), style: warn),
                ),
              if (r.unknown.isNotEmpty)
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 4, 16, 0),
                  child: Text(
                    l.netRulesUnknown(r.unknown.join(', ')),
                    key: const Key('netrules.unknown'),
                    style: muted,
                  ),
                ),
              if (r.unreadable)
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
                  child: Text(l.netRulesUnreadable, key: const Key('netrules.unreadable'), style: warn),
                ),
              if (!r.exists && !r.unreadable)
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
                  child: Text(l.netRulesNone, key: const Key('netrules.none'), style: muted),
                ),
              if (r.exists && r.updatedAt != null)
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 4, 16, 0),
                  child: Text(l.netRulesUpdated(formatDate(l, r.updatedAt!)), style: muted),
                ),
              SectionTitle(l.netRulesMode),
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 0, 16, 4),
                child: Text(l.netRulesModeHelp, style: muted),
              ),
              RadioGroup<String>(
                groupValue: r.mode,
                onChanged: (m) {
                  if (_saving || m == null || m == r.mode) return;
                  _save(mode: m);
                },
                child: Column(
                  children: [
                    for (final (value, title, text) in [
                      ('', l.netRulesModeNone, l.netRulesModeNoneText),
                      ('all', l.routingModeAll, l.netRulesModeAllText),
                      ('except', l.routingModeExcept, l.netRulesModeExceptText),
                      ('only', l.routingModeOnly, l.netRulesModeOnlyText),
                    ])
                      RadioListTile<String>(
                        key: Key('netrules.mode.${value.isEmpty ? 'none' : value}'),
                        value: value,
                        title: Text(title),
                        subtitle: Text(text),
                      ),
                  ],
                ),
              ),
              if (r.presets.isNotEmpty) ...[
                SectionTitle(l.routingPresets),
                for (final preset in _shownPresets(r)) _presetTile(context, r, preset),
              ],
              SectionTitle(l.netRulesSites),
              if (sites.isEmpty)
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
                  child: Text(l.netRulesSitesEmpty, style: muted),
                ),
              for (final (i, s) in sites.indexed)
                ListTile(
                  key: Key('netrules.site.$i'),
                  title: Text(s.entry, overflow: TextOverflow.ellipsis),
                  subtitle: Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: StatusChip(
                      label: routingActionWord(l, s.action),
                      tone: s.action == 'direct' ? Tone.warn : Tone.good,
                    ),
                  ),
                  onTap: _saving ? null : () => _editSite(r, i),
                  trailing: IconButton(
                    key: Key('netrules.site.$i.delete'),
                    tooltip: l.remove,
                    icon: const Icon(Icons.delete_outline),
                    onPressed: _saving ? null : () => _saveSites(r, [...sites]..removeAt(i)),
                  ),
                ),
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
                child: Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: OutlinedButton.icon(
                    key: const Key('netrules.addSite'),
                    onPressed: _saving ? null : () => _editSite(r),
                    icon: const Icon(Icons.add),
                    label: Text(l.routingAdd),
                  ),
                ),
              ),
              SectionTitle(l.routingUrlLists),
              if (urls.isEmpty)
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
                  child: Text(l.netRulesUrlEmpty, style: muted),
                ),
              for (final x in urls) _listTile(context, r, x),
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
                child: Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: OutlinedButton.icon(
                    key: const Key('netrules.addUrl'),
                    onPressed: _saving ? null : () => _addUrl(r),
                    icon: const Icon(Icons.link),
                    label: Text(l.routingUrlAdd),
                  ),
                ),
              ),
              if (others.isNotEmpty) ...[
                SectionTitle(l.netRulesOther),
                for (final x in others) _listTile(context, r, x),
              ],
              if (r.exists) ...[
                const SizedBox(height: 16),
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 16),
                  child: Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: TextButton.icon(
                      key: const Key('netrules.clear'),
                      onPressed: _saving ? null : _clear,
                      icon: const Icon(Icons.delete_sweep_outlined),
                      label: Text(l.netRulesClear),
                    ),
                  ),
                ),
              ],
              const SizedBox(height: 24),
            ],
          ),
        ),
      ],
    );
  }

  List<RoutingPreset> _shownPresets(NetworkRules r) {
    const order = ['ru-direct', 'ru-direct-ip', 'ru-blocked', 'ru-blocked-full'];
    int rank(RoutingPreset p) {
      final i = order.indexOf(p.id);
      return i < 0 ? order.length : i;
    }

    return [...r.presets]..sort((a, b) => rank(a) - rank(b));
  }

  Widget _presetTile(BuildContext context, NetworkRules r, RoutingPreset preset) {
    final l = context.l;
    final p = KvnTokens.of(context).palette;
    final on = r.lists.any((x) => x.isPreset && x.preset == preset.id);
    final text = presetText(l, preset.id);
    final note = presetNote(l, preset);
    return ListTile(
      key: Key('netrules.preset.${preset.id}'),
      isThreeLine: true,
      title: Text(presetTitle(l, preset.id)),
      subtitle: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (text.isNotEmpty) Text(text),
          if (note != null) Text(note, style: TextStyle(color: preset.heavy ? p.warn : p.muted)),
        ],
      ),
      trailing: Switch(
        key: Key('netrules.preset.${preset.id}.switch'),
        value: on,
        onChanged: _saving ? null : (v) => _setPreset(r, preset, v),
      ),
    );
  }

  Widget _listTile(BuildContext context, NetworkRules r, NetworkRuleList x) {
    final l = context.l;
    final p = KvnTokens.of(context).palette;
    final title = x.name.isNotEmpty ? x.name : (x.isUrl ? x.host : x.id);
    final what = [routingActionWord(l, x.action), if (x.isInline) l.netRulesEntries(x.entries.length)].join(' · ');
    return ListTile(
      key: Key('netrules.list.${x.id}'),
      title: Text(title, overflow: TextOverflow.ellipsis),
      subtitle: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (x.isUrl && x.host != title) Text(x.host, overflow: TextOverflow.ellipsis),
          Text(what, style: TextStyle(color: p.muted)),
        ],
      ),
      trailing: IconButton(
        key: Key('netrules.list.${x.id}.delete'),
        tooltip: l.remove,
        icon: const Icon(Icons.delete_outline),
        onPressed: _saving ? null : () => _removeList(r, x),
      ),
    );
  }
}
