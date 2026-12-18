import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../core/kvn_core.dart';
import '../core/models.dart';
import '../l10n/app_localizations.dart';
import '../platform.dart';
import '../state/app_controller.dart';
import 'common.dart';
import 'messages.dart';
import 'theme.dart';

// Split tunnelling by app (Android, docs/M5.md 3.2, 10.1, 11): one setting
// for the device — every app through the VPN, all but the selected, or
// only the selected. The core keeps it (routing.apps_*); the VPN service
// applies it to every TUN it builds and builds a new one when it changes
// (the VPN reconnects). The list comes from the platform: apps with a home
// screen icon. Nothing here logs or reports the user's apps.

/// The short name of a per-app setting for summaries.
String appsModeShort(AppLocalizations l, AppsInfo a) => switch (a.mode) {
  'exclude' => l.appsModeExcludeShort(a.packages.length),
  'only' => l.appsModeOnlyShort(a.packages.length),
  _ => l.appsModeAllShort,
};

/// The "Apps" row of the screen "What goes through the VPN" (Android).
class AppsRow extends StatelessWidget {
  const AppsRow({super.key});

  @override
  Widget build(BuildContext context) {
    final app = AppScope.of(context);
    if (!app.appsOffered) return const SizedBox.shrink();
    final l = context.l;
    final a = app.apps;
    return ListTile(
      key: const Key('routing.apps'),
      leading: const Icon(Icons.apps),
      title: Text(l.appsRow),
      subtitle: Text(l.appsRowNote(a == null ? l.appsModeAllShort : appsModeShort(l, a))),
      trailing: const Icon(Icons.chevron_right),
      onTap: () => Navigator.push(context, MaterialPageRoute<void>(builder: (_) => const AppsScreen())),
    );
  }
}

/// The screen "Apps": the mode, the searchable list with check boxes
/// (selected first), the lockdown warning, and an "Apply" bar while the
/// choice differs from the saved one.
class AppsScreen extends StatefulWidget {
  const AppsScreen({super.key});

  @override
  State<AppsScreen> createState() => _AppsScreenState();
}

class _AppsScreenState extends State<AppsScreen> {
  AppsInfo? _saved;
  Object? _loadError;
  bool _damaged = false;

  // The choice being edited.
  String _mode = 'all';
  final Set<String> _selected = {};

  // The selected apps when the screen opened or the choice was applied:
  // they stay on top (a box ticked now does not jump away).
  Set<String> _top = {};

  List<InstalledApp>? _installed;
  Object? _installedError;
  bool? _lockdown;
  bool _saving = false;
  final _search = TextEditingController();
  String _query = '';

  AppSelector get _platform => AppScope.read(context).platform as AppSelector;

  @override
  void initState() {
    super.initState();
    _load();
    _loadInstalled();
    _loadLockdown();
  }

  @override
  void dispose() {
    _search.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    final app = AppScope.read(context);
    try {
      final a = AppsInfo.fromJson(await app.core.call('routing.apps_get'));
      if (!mounted) return;
      setState(() {
        _take(a);
        _loadError = null;
        _damaged = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _loadError = e;
        _damaged = e is CoreException && e.code == ErrorCode.storageCorrupt;
      });
    }
  }

  Future<void> _loadInstalled() async {
    try {
      final list = await _platform.installedApps();
      if (mounted) setState(() => _installed = list);
    } catch (e) {
      if (mounted) setState(() => _installedError = e);
    }
  }

  Future<void> _loadLockdown() async {
    try {
      final v = await _platform.vpnLockdown();
      if (mounted) setState(() => _lockdown = v);
    } catch (_) {
      // unknown: no warning
    }
  }

  void _take(AppsInfo a) {
    _saved = a;
    _mode = a.mode;
    _selected
      ..clear()
      ..addAll(a.packages);
    _top = {...a.packages};
  }

  bool get _dirty {
    final s = _saved;
    if (s == null) return false;
    return s.mode != _mode || s.packages.length != _selected.length || !s.packages.every(_selected.contains);
  }

  bool get _vpnOn => AppScope.read(context).vpn.state == 'running';

  Future<void> _apply() async {
    if (_saving) return;
    final app = AppScope.read(context);
    setState(() => _saving = true);
    try {
      final r = await app.setApps(mode: _mode, packages: _selected.toList());
      if (!mounted) return;
      setState(() {
        _take(r);
        _damaged = false;
        _loadError = null;
      });
      showMessage(context, context.l.saved);
    } catch (e) {
      if (mounted) showMessage(context, errorText(context.l, e));
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  Future<void> _reset() async {
    final app = AppScope.read(context);
    setState(() => _saving = true);
    try {
      final r = await app.setApps(mode: 'all', packages: const []);
      if (!mounted) return;
      setState(() {
        _take(r);
        _damaged = false;
        _loadError = null;
      });
    } catch (e) {
      if (mounted) showMessage(context, errorText(context.l, e));
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  Future<void> _maybeLeave() async {
    final l = context.l;
    final ok = await confirm(
      context,
      title: l.appsDiscardTitle,
      text: l.appsDiscardText,
      action: l.appsDiscard,
      destructive: true,
    );
    if (ok && mounted) Navigator.pop(context);
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    // Rebuild when the VPN state changes (the reconnect warning).
    AppScope.of(context);
    final saved = _saved;
    final Widget body;
    if (saved == null) {
      body = _damaged
          ? _AppsDamaged(saving: _saving, onReset: _reset)
          : _loadError != null
          ? Center(
              child: SingleChildScrollView(
                child: ErrorPanel(error: _loadError!, onRetry: _load),
              ),
            )
          : const Center(child: CircularProgressIndicator());
    } else {
      body = _content(context);
    }
    return PopScope(
      canPop: !_dirty,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) _maybeLeave();
      },
      child: Scaffold(
        appBar: AppBar(
          title: Text(l.appsTitle),
          bottom: _saving
              ? const PreferredSize(preferredSize: Size.fromHeight(2), child: LinearProgressIndicator(minHeight: 2))
              : null,
        ),
        body: SafeArea(child: body),
        bottomNavigationBar: saved != null && _dirty ? _applyBar(context) : null,
      ),
    );
  }

  Widget _applyBar(BuildContext context) {
    final l = context.l;
    final p = KvnTokens.of(context).palette;
    final muted = Theme.of(context).textTheme.bodyMedium?.copyWith(color: p.muted);
    final needOne = _mode == 'only' && _selected.isEmpty;
    return DecoratedBox(
      decoration: BoxDecoration(
        color: Theme.of(context).scaffoldBackgroundColor,
        border: Border(top: BorderSide(color: p.outline)),
      ),
      child: SafeArea(
        top: false,
        // Not Constrained: an Align without a height factor would fill the
        // whole height the bottom bar is offered.
        child: Align(
          alignment: Alignment.topCenter,
          heightFactor: 1,
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 720),
            child: Padding(
              padding: const EdgeInsets.fromLTRB(16, 12, 16, 12),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (needOne)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 8),
                      child: Text(l.appsPickOne, key: const Key('apps.pickOne'), style: muted),
                    )
                  else if (_vpnOn)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 8),
                      child: Text(l.appsReconnect, key: const Key('apps.reconnect'), style: muted),
                    ),
                  FilledButton(
                    key: const Key('apps.apply'),
                    onPressed: _saving || needOne ? null : _apply,
                    child: _saving ? const ButtonSpinner() : Text(l.appsApply),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  /// The rows of the list: selected first (in name order), then the rest,
  /// filtered by the search.
  List<_Row> _rows() {
    final installed = _installed ?? const <InstalledApp>[];
    final known = {for (final a in installed) a.package};
    final q = _query.trim().toLowerCase();
    bool match(String label, String pkg) =>
        q.isEmpty || label.toLowerCase().contains(q) || pkg.toLowerCase().contains(q);
    final top = <_Row>[
      for (final a in installed)
        if (_top.contains(a.package) && match(a.label, a.package)) _Row(a.package, a.label, true),
      // Selected earlier, not on the device (now): their package as the name.
      for (final pkg in ([..._top.union(_selected).difference(known)]..sort()))
        if (match(pkg, pkg)) _Row(pkg, pkg, false),
    ];
    final rest = <_Row>[
      for (final a in installed)
        if (!_top.contains(a.package) && match(a.label, a.package)) _Row(a.package, a.label, true),
    ];
    return [
      if (top.isNotEmpty) _Row.header(context.l.appsSelected),
      ...top,
      if (top.isNotEmpty && rest.isNotEmpty) _Row.header(context.l.appsOthers),
      ...rest,
    ];
  }

  Widget _content(BuildContext context) {
    final l = context.l;
    final theme = Theme.of(context);
    final p = KvnTokens.of(context).palette;
    final muted = theme.textTheme.bodyMedium?.copyWith(color: p.muted);
    final installed = _installed;
    final known = {for (final a in installed ?? const <InstalledApp>[]) a.package};
    final noneInstalled =
        _mode == 'only' && installed != null && _selected.isNotEmpty && !_selected.any(known.contains);
    final rows = _mode == 'all' || installed == null ? const <_Row>[] : _rows();
    return CustomScrollView(
      slivers: [
        SliverToBoxAdapter(
          child: Constrained(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 16, 16, 0),
                  child: Text(l.appsFor, style: muted),
                ),
                if (_lockdown == true && _mode != 'all')
                  Padding(
                    padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
                    child: _Warning(key: const Key('apps.lockdown'), text: l.appsLockdown),
                  ),
                if (noneInstalled)
                  Padding(
                    padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
                    child: _Warning(key: const Key('apps.noneInstalled'), text: l.appsNoneInstalled),
                  ),
                SectionTitle(l.routingModeTitle),
                RadioGroup<String>(
                  groupValue: _mode,
                  onChanged: (m) {
                    if (_saving || m == null) return;
                    setState(() => _mode = m);
                  },
                  child: Column(
                    children: [
                      for (final (value, title, text) in [
                        ('all', l.appsModeAll, l.appsModeAllText),
                        ('exclude', l.appsModeExclude, l.appsModeExcludeText),
                        ('only', l.appsModeOnly, l.appsModeOnlyText),
                      ])
                        RadioListTile<String>(
                          key: Key('apps.mode.$value'),
                          value: value,
                          title: Text(title),
                          subtitle: Text(text),
                        ),
                    ],
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 4, 16, 8),
                  child: Text(l.appsOutsideNote, key: const Key('apps.outsideNote'), style: muted),
                ),
                if (_mode != 'all') ...[
                  Padding(
                    padding: const EdgeInsets.fromLTRB(16, 8, 16, 8),
                    child: TextField(
                      key: const Key('apps.search'),
                      controller: _search,
                      autocorrect: false,
                      decoration: InputDecoration(prefixIcon: const Icon(Icons.search), hintText: l.appsSearch),
                      onChanged: (v) => setState(() => _query = v),
                    ),
                  ),
                  if (installed == null && _installedError == null)
                    const Padding(
                      padding: EdgeInsets.all(24),
                      child: Center(child: CircularProgressIndicator()),
                    )
                  else if (_installedError != null)
                    Padding(
                      padding: const EdgeInsets.all(16),
                      child: Text(errorText(l, _installedError!), style: TextStyle(color: theme.colorScheme.error)),
                    )
                  else if (rows.isEmpty)
                    Padding(
                      padding: const EdgeInsets.all(16),
                      child: Text(_query.isEmpty ? l.appsListEmpty : l.appsNoMatch, style: muted),
                    ),
                ],
              ],
            ),
          ),
        ),
        // Built lazily: a phone has hundreds of apps; icons load per row.
        SliverList.builder(
          itemCount: rows.length,
          itemBuilder: (context, i) => Constrained(
            child: SizedBox(width: double.infinity, child: _rowWidget(context, rows[i])),
          ),
        ),
        const SliverToBoxAdapter(child: SizedBox(height: 24)),
      ],
    );
  }

  Widget _rowWidget(BuildContext context, _Row r) {
    if (r.header != null) return SectionTitle(r.header!);
    final l = context.l;
    final on = _selected.contains(r.package);
    return CheckboxListTile(
      key: Key('apps.app.${r.package}'),
      value: on,
      onChanged: _saving
          ? null
          : (v) => setState(() {
              if (v == true) {
                _selected.add(r.package);
              } else {
                _selected.remove(r.package);
              }
            }),
      secondary: r.installed ? AppIcon(package: r.package) : const Icon(Icons.block, size: 40),
      title: Text(r.label, overflow: TextOverflow.ellipsis),
      subtitle: r.installed ? null : Text(l.appsNotInstalled),
    );
  }
}

class _Row {
  _Row(this.package, this.label, this.installed) : header = null;
  _Row.header(String this.header) : package = '', label = '', installed = false;

  final String package;
  final String label;
  final bool installed;

  /// A section title instead of an app.
  final String? header;
}

class _Warning extends StatelessWidget {
  const _Warning({super.key, required this.text});

  final String text;

  @override
  Widget build(BuildContext context) {
    final (bg, fg) = Tone.warn.colors(context);
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(color: bg, borderRadius: BorderRadius.circular(kvnChipRadius)),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.warning_amber, color: fg),
          const SizedBox(width: 12),
          Expanded(
            child: Text(text, style: Theme.of(context).textTheme.bodyMedium?.copyWith(color: fg)),
          ),
        ],
      ),
    );
  }
}

/// The setting cannot be read: say so and offer to start over (every app
/// through the VPN).
class _AppsDamaged extends StatelessWidget {
  const _AppsDamaged({required this.saving, required this.onReset});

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
              Text(l.appsDamaged, key: const Key('apps.damaged'), textAlign: TextAlign.center),
              const SizedBox(height: 16),
              FilledButton(
                key: const Key('apps.reset'),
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

/// An app's icon, asked from the platform when the row is built (drawn
/// there off the UI thread, at the row's size) and cached.
class AppIcon extends StatefulWidget {
  const AppIcon({super.key, required this.package, this.size = 40});

  final String package;
  final double size;

  @override
  State<AppIcon> createState() => _AppIconState();
}

class _AppIconState extends State<AppIcon> {
  Uint8List? _png;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _fetch();
  }

  @override
  void didUpdateWidget(AppIcon old) {
    super.didUpdateWidget(old);
    if (old.package != widget.package) _fetch();
  }

  void _fetch() {
    final platform = AppScope.read(context).platform;
    if (platform is! AppSelector) return;
    final selector = platform as AppSelector;
    final px = (widget.size * MediaQuery.devicePixelRatioOf(context)).round().clamp(16, 192);
    final pkg = widget.package;
    _png = _IconCache.peek(pkg, px);
    if (_png != null) return;
    _IconCache.get(selector, pkg, px).then((png) {
      if (mounted && widget.package == pkg && png != null) setState(() => _png = png);
    });
  }

  @override
  Widget build(BuildContext context) {
    final png = _png;
    if (png == null) {
      return Icon(Icons.android, size: widget.size, color: KvnTokens.of(context).palette.muted);
    }
    return Image.memory(png, width: widget.size, height: widget.size, gaplessPlayback: true);
  }
}

/// Icons already asked for, by package and size: the most recent ones
/// (a long list scrolled back and forth does not ask again).
abstract final class _IconCache {
  static const _max = 300;
  // Insertion-ordered (a map literal is a LinkedHashMap).
  static final _futures = <String, Future<Uint8List?>>{};
  static final _done = <String, Uint8List?>{};

  static String _key(String pkg, int px) => '$pkg@$px';

  static Uint8List? peek(String pkg, int px) => _done[_key(pkg, px)];

  static Future<Uint8List?> get(AppSelector platform, String pkg, int px) {
    final k = _key(pkg, px);
    final f = _futures.remove(k);
    if (f != null) {
      _futures[k] = f; // most recent last
      return f;
    }
    final next = platform.appIcon(pkg, px).then<Uint8List?>((v) => _done[k] = v, onError: (Object _) => null);
    _futures[k] = next;
    while (_futures.length > _max) {
      final old = _futures.keys.first;
      _futures.remove(old);
      _done.remove(old);
    }
    return next;
  }
}
