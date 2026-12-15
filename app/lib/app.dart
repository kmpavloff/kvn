import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'l10n/app_localizations.dart';
import 'state/app_controller.dart';
import 'ui/root.dart';
import 'ui/theme.dart';

/// The app: theme (system light/dark), localization (ru, en) and the
/// root screen.
class KvnApp extends StatelessWidget {
  const KvnApp({super.key, required this.controller, this.fontFallback});

  final AppController controller;

  /// Fonts for glyphs the main font lacks; only screenshots in tests need
  /// it (the platforms fall back on their own).
  final List<String>? fontFallback;

  // Android 15 draws apps edge to edge: the system bars are transparent
  // and their icons must suit the theme. App bars set their own style over
  // this one; screens without one (start, errors) and the navigation bar
  // get this.
  static SystemUiOverlayStyle _systemBars(Brightness b) =>
      (b == Brightness.dark ? SystemUiOverlayStyle.light : SystemUiOverlayStyle.dark).copyWith(
        statusBarColor: Colors.transparent,
        systemNavigationBarColor: Colors.transparent,
        systemNavigationBarDividerColor: Colors.transparent,
        systemNavigationBarIconBrightness: b == Brightness.dark ? Brightness.light : Brightness.dark,
      );

  @override
  Widget build(BuildContext context) {
    return AppScope(
      controller: controller,
      child: _NoRoutePushes(
        child: ValueListenableBuilder<Locale?>(
          valueListenable: controller.localeValue,
          builder: (context, locale, _) => MaterialApp(
            navigatorKey: rootNavigatorKey,
            onGenerateTitle: (context) => controller.info?.name.isNotEmpty == true ? controller.info!.name : 'kvn',
            debugShowCheckedModeBanner: false,
            theme: kvnTheme(Brightness.light, fontFallback: fontFallback),
            darkTheme: kvnTheme(Brightness.dark, fontFallback: fontFallback),
            themeMode: ThemeMode.system,
            locale: locale,
            supportedLocales: AppLocalizations.supportedLocales,
            localizationsDelegates: const [AppLocalizations.delegate, ...GlobalMaterialLocalizations.delegates],
            builder: (context, child) => AnnotatedRegion<SystemUiOverlayStyle>(
              value: _systemBars(Theme.of(context).brightness),
              child: child ?? const SizedBox.shrink(),
            ),
            home: const Root(),
          ),
        ),
      ),
    );
  }
}

/// Swallows route pushes from the platform (`flutter/navigation`). The app
/// has no named routes: `kvn://` links come through the platform channel
/// (`kvn/platform`). Should the platform still push a link as a route (on
/// Android it does unless deep linking is turned off for the activity),
/// [MaterialApp] would try to push it as a named route and fail in
/// `_onUnknownRoute`. Registered above [MaterialApp], so this observer is
/// asked before the app's own one.
class _NoRoutePushes extends StatefulWidget {
  const _NoRoutePushes({required this.child});

  final Widget child;

  @override
  State<_NoRoutePushes> createState() => _NoRoutePushesState();
}

class _NoRoutePushesState extends State<_NoRoutePushes> with WidgetsBindingObserver {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  Future<bool> didPushRouteInformation(RouteInformation routeInformation) async => true;

  @override
  Widget build(BuildContext context) => widget.child;
}
