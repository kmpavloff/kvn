import 'package:material_ui/material_ui.dart';

import 'l10n/app_localizations.dart';
import 'state/app_controller.dart';
import 'ui/root.dart';

/// The app: theme (system light/dark), localization (ru, en) and the
/// root screen.
class KvnApp extends StatelessWidget {
  const KvnApp({super.key, required this.controller});

  final AppController controller;

  static const _seed = Color(0xFF2F6F62);

  static ThemeData theme(Brightness b) {
    final scheme = ColorScheme.fromSeed(seedColor: _seed, brightness: b);
    return ThemeData(
      colorScheme: scheme,
      visualDensity: VisualDensity.standard,
      inputDecorationTheme: const InputDecorationTheme(border: OutlineInputBorder()),
      cardTheme: CardThemeData(
        elevation: 0,
        color: scheme.surfaceContainerLow,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
        margin: EdgeInsets.zero,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return AppScope(
      controller: controller,
      child: ValueListenableBuilder<Locale?>(
        valueListenable: controller.localeValue,
        builder: (context, locale, _) => MaterialApp(
          navigatorKey: rootNavigatorKey,
          onGenerateTitle: (context) => controller.info?.name.isNotEmpty == true ? controller.info!.name : 'kvn',
          debugShowCheckedModeBanner: false,
          theme: theme(Brightness.light),
          darkTheme: theme(Brightness.dark),
          themeMode: ThemeMode.system,
          locale: locale,
          supportedLocales: AppLocalizations.supportedLocales,
          localizationsDelegates: const [AppLocalizations.delegate, ...GlobalMaterialLocalizations.delegates],
          home: const Root(),
        ),
      ),
    );
  }
}
