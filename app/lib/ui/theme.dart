import 'package:material_ui/material_ui.dart';

/// The colours of the app in one brightness: cool slate neutrals, a
/// restrained blue accent and soft status tones. Widgets take colours from
/// here (through [KvnTokens]) or from the [ColorScheme] built from it.
class KvnPalette {
  const KvnPalette({
    required this.background,
    required this.card,
    required this.raised,
    required this.hairline,
    required this.outline,
    required this.text,
    required this.muted,
    required this.primary,
    required this.onPrimary,
    required this.accentSoft,
    required this.onAccentSoft,
    required this.good,
    required this.goodSoft,
    required this.onGoodSoft,
    required this.warn,
    required this.warnSoft,
    required this.onWarnSoft,
    required this.bad,
    required this.badSoft,
    required this.onBadSoft,
    required this.neutralSoft,
    required this.onNeutralSoft,
  });

  static const light = KvnPalette(
    background: Color(0xFFF2F4F7),
    card: Color(0xFFFFFFFF),
    raised: Color(0xFFE7EBF0),
    hairline: Color(0xFFDDE2E9),
    outline: Color(0xFF7C8797),
    text: Color(0xFF17202B),
    muted: Color(0xFF566273),
    primary: Color(0xFF2D5DA1),
    onPrimary: Color(0xFFFFFFFF),
    accentSoft: Color(0xFFE2EAF6),
    onAccentSoft: Color(0xFF1C3D6E),
    good: Color(0xFF27714F),
    goodSoft: Color(0xFFDFF1E7),
    onGoodSoft: Color(0xFF185238),
    warn: Color(0xFF9A5B00),
    warnSoft: Color(0xFFFBEBD3),
    onWarnSoft: Color(0xFF653A00),
    bad: Color(0xFFB3261E),
    badSoft: Color(0xFFFADFDC),
    onBadSoft: Color(0xFF7A1712),
    neutralSoft: Color(0xFFE7EBF0),
    onNeutralSoft: Color(0xFF465263),
  );

  static const dark = KvnPalette(
    background: Color(0xFF0F141A),
    card: Color(0xFF18202A),
    raised: Color(0xFF232C38),
    hairline: Color(0xFF29323E),
    outline: Color(0xFF6C7787),
    text: Color(0xFFE5E9EF),
    muted: Color(0xFF9AA6B5),
    primary: Color(0xFF8DB5EE),
    onPrimary: Color(0xFF0D2547),
    accentSoft: Color(0xFF1F3453),
    onAccentSoft: Color(0xFFD4E3F9),
    good: Color(0xFF6CC99B),
    goodSoft: Color(0xFF16372A),
    onGoodSoft: Color(0xFFBCEAD2),
    warn: Color(0xFFEDB35C),
    warnSoft: Color(0xFF3B2C13),
    onWarnSoft: Color(0xFFF6DDB2),
    bad: Color(0xFFF1A19A),
    badSoft: Color(0xFF46201D),
    onBadSoft: Color(0xFFF8D2CE),
    neutralSoft: Color(0xFF262F3B),
    onNeutralSoft: Color(0xFFB3BDCA),
  );

  static KvnPalette of(Brightness b) => b == Brightness.dark ? dark : light;

  /// Screen background.
  final Color background;

  /// Cards and list rows.
  final Color card;

  /// Raised or nested surfaces: tonal buttons, tracks.
  final Color raised;

  /// Dividers and card borders.
  final Color hairline;

  /// Borders of controls (at least 3:1 against [card]).
  final Color outline;

  final Color text;

  /// Secondary text (at least 4.5:1 against [background] and [card]).
  final Color muted;

  /// The accent: filled buttons, links, the connect button, progress.
  final Color primary;
  final Color onPrimary;
  final Color accentSoft;
  final Color onAccentSoft;

  /// Connected, active, done.
  final Color good;
  final Color goodSoft;
  final Color onGoodSoft;

  /// Paused, over quota, no link to the server, warnings.
  final Color warn;
  final Color warnSoft;
  final Color onWarnSoft;

  /// Blocked, failed, destructive.
  final Color bad;
  final Color badSoft;
  final Color onBadSoft;

  final Color neutralSoft;
  final Color onNeutralSoft;
}

/// Radius of cards and list rows.
const kvnCardRadius = 20.0;

/// Radius of chips and small panels.
const kvnChipRadius = 12.0;

/// What widgets need from the theme beyond [ColorScheme]: the full
/// palette (status tones, soft accents).
@immutable
class KvnTokens extends ThemeExtension<KvnTokens> {
  const KvnTokens(this.palette);

  final KvnPalette palette;

  static KvnTokens of(BuildContext context) => Theme.of(context).extension<KvnTokens>()!;

  @override
  KvnTokens copyWith({KvnPalette? palette}) => KvnTokens(palette ?? this.palette);

  // Light and dark are not blended into each other.
  @override
  KvnTokens lerp(KvnTokens? other, double t) => t < 0.5 || other == null ? this : other;
}

/// The type scale over the platform's system font (Roboto on Android, San
/// Francisco on macOS). Only weights 400 and 500, which every system font
/// has.
TextTheme _textTheme(TextTheme base) {
  TextStyle? t(TextStyle? s, double size, FontWeight w, {double spacing = 0, double height = 1.3}) =>
      s?.copyWith(fontSize: size, fontWeight: w, letterSpacing: spacing, height: height);
  const regular = FontWeight.w400;
  const medium = FontWeight.w500;
  return base.copyWith(
    headlineMedium: t(base.headlineMedium, 28, medium, spacing: -0.4, height: 1.2),
    headlineSmall: t(base.headlineSmall, 24, medium, spacing: -0.3, height: 1.25),
    titleLarge: t(base.titleLarge, 20, medium, spacing: -0.2),
    titleMedium: t(base.titleMedium, 16, medium),
    titleSmall: t(base.titleSmall, 14, medium, spacing: 0.1),
    bodyLarge: t(base.bodyLarge, 16, regular, height: 1.5),
    bodyMedium: t(base.bodyMedium, 14.5, regular, spacing: 0.1, height: 1.45),
    bodySmall: t(base.bodySmall, 12.5, regular, spacing: 0.2, height: 1.4),
    labelLarge: t(base.labelLarge, 15, medium, spacing: 0.1),
    labelMedium: t(base.labelMedium, 12.5, medium, spacing: 0.2),
  );
}

/// The theme in brightness [b]. [fontFallback]: font families for glyphs
/// the system font lacks (screenshots in tests, where there is no system
/// fallback).
ThemeData kvnTheme(Brightness b, {List<String>? fontFallback}) {
  final p = KvnPalette.of(b);
  final dark = b == Brightness.dark;
  final scheme = ColorScheme(
    brightness: b,
    primary: p.primary,
    onPrimary: p.onPrimary,
    primaryContainer: p.accentSoft,
    onPrimaryContainer: p.onAccentSoft,
    secondary: p.muted,
    onSecondary: p.card,
    secondaryContainer: p.raised,
    onSecondaryContainer: p.text,
    tertiary: p.warn,
    onTertiary: p.card,
    tertiaryContainer: p.warnSoft,
    onTertiaryContainer: p.onWarnSoft,
    error: p.bad,
    onError: dark ? p.background : const Color(0xFFFFFFFF),
    errorContainer: p.badSoft,
    onErrorContainer: p.onBadSoft,
    surface: p.background,
    onSurface: p.text,
    onSurfaceVariant: p.muted,
    surfaceDim: p.background,
    surfaceBright: p.card,
    surfaceContainerLowest: p.card,
    surfaceContainerLow: p.card,
    surfaceContainer: p.card,
    surfaceContainerHigh: dark ? p.raised : p.card,
    surfaceContainerHighest: p.raised,
    outline: p.outline,
    outlineVariant: p.hairline,
    shadow: const Color(0xFF000000),
    scrim: const Color(0xFF000000),
    inverseSurface: p.text,
    onInverseSurface: p.background,
    inversePrimary: p.primary,
    surfaceTint: const Color(0x00000000),
  );
  final base = ThemeData(colorScheme: scheme, brightness: b, visualDensity: VisualDensity.standard);
  final text = _textTheme(base.textTheme)
      .apply(bodyColor: p.text, displayColor: p.text, fontFamilyFallback: fontFallback);

  const buttonShape = StadiumBorder();
  const buttonSize = Size(64, 48);
  const buttonPadding = EdgeInsets.symmetric(horizontal: 20);
  OutlineInputBorder field(Color color, [double width = 1]) => OutlineInputBorder(
    borderRadius: BorderRadius.circular(14),
    borderSide: BorderSide(color: color, width: width),
  );

  return base.copyWith(
    extensions: [KvnTokens(p)],
    textTheme: text,
    scaffoldBackgroundColor: p.background,
    canvasColor: p.background,
    dividerColor: p.hairline,
    dividerTheme: DividerThemeData(color: p.hairline, thickness: 1, space: 1),
    appBarTheme: AppBarTheme(
      backgroundColor: p.background,
      foregroundColor: p.text,
      surfaceTintColor: const Color(0x00000000),
      elevation: 0,
      scrolledUnderElevation: 0,
      centerTitle: false,
      titleTextStyle: text.titleLarge,
    ),
    cardTheme: CardThemeData(
      elevation: 0,
      color: p.card,
      surfaceTintColor: const Color(0x00000000),
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(kvnCardRadius)),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        minimumSize: buttonSize,
        padding: buttonPadding,
        shape: buttonShape,
        textStyle: text.labelLarge,
        disabledBackgroundColor: p.text.withValues(alpha: 0.10),
        disabledForegroundColor: p.text.withValues(alpha: 0.42),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        minimumSize: buttonSize,
        padding: buttonPadding,
        shape: buttonShape,
        textStyle: text.labelLarge,
        foregroundColor: p.text,
        side: BorderSide(color: p.outline),
      ),
    ),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(shape: buttonShape, textStyle: text.labelLarge),
    ),
    floatingActionButtonTheme: FloatingActionButtonThemeData(
      backgroundColor: p.primary,
      foregroundColor: p.onPrimary,
      elevation: 0,
      focusElevation: 0,
      hoverElevation: 1,
      highlightElevation: 1,
      extendedTextStyle: text.labelLarge,
      shape: buttonShape,
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: false,
      border: field(p.outline),
      enabledBorder: field(p.outline),
      focusedBorder: field(p.primary, 2),
      errorBorder: field(p.bad, 1.5),
      focusedErrorBorder: field(p.bad, 1.5),
      floatingLabelStyle: TextStyle(color: p.primary),
      helperMaxLines: 3,
    ),
    listTileTheme: ListTileThemeData(
      iconColor: p.muted,
      textColor: p.text,
      subtitleTextStyle: text.bodyMedium?.copyWith(color: p.muted, fontSize: 13.5),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(kvnCardRadius)),
    ),
    navigationBarTheme: NavigationBarThemeData(
      backgroundColor: p.card,
      surfaceTintColor: const Color(0x00000000),
      elevation: 0,
      height: 72,
      indicatorColor: p.accentSoft,
      indicatorShape: buttonShape,
      iconTheme: WidgetStateProperty.resolveWith(
        (s) => IconThemeData(color: s.contains(WidgetState.selected) ? p.onAccentSoft : p.muted, size: 24),
      ),
      labelTextStyle: WidgetStateProperty.resolveWith(
        (s) =>
            text.labelMedium?.copyWith(color: s.contains(WidgetState.selected) ? p.text : p.muted, letterSpacing: 0.1),
      ),
    ),
    navigationRailTheme: NavigationRailThemeData(
      backgroundColor: p.card,
      indicatorColor: p.accentSoft,
      selectedIconTheme: IconThemeData(color: p.onAccentSoft),
      unselectedIconTheme: IconThemeData(color: p.muted),
      selectedLabelTextStyle: text.labelMedium?.copyWith(color: p.text),
      unselectedLabelTextStyle: text.labelMedium?.copyWith(color: p.muted),
    ),
    progressIndicatorTheme: ProgressIndicatorThemeData(
      color: p.primary,
      linearTrackColor: p.raised,
      circularTrackColor: const Color(0x00000000),
      borderRadius: BorderRadius.circular(4),
      refreshBackgroundColor: p.card,
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: dark ? p.raised : p.card,
      surfaceTintColor: const Color(0x00000000),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(kvnCardRadius + 4)),
      titleTextStyle: text.titleLarge,
      contentTextStyle: text.bodyMedium?.copyWith(color: p.muted),
    ),
    popupMenuTheme: PopupMenuThemeData(
      color: dark ? p.raised : p.card,
      surfaceTintColor: const Color(0x00000000),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(kvnChipRadius + 4)),
    ),
    snackBarTheme: SnackBarThemeData(
      backgroundColor: p.text,
      contentTextStyle: text.bodyMedium?.copyWith(color: p.background),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(kvnChipRadius + 4)),
    ),
    segmentedButtonTheme: SegmentedButtonThemeData(
      style: SegmentedButton.styleFrom(
        selectedBackgroundColor: p.accentSoft,
        selectedForegroundColor: p.onAccentSoft,
        side: BorderSide(color: p.outline),
        shape: buttonShape,
      ),
    ),
    expansionTileTheme: ExpansionTileThemeData(iconColor: p.muted, collapsedIconColor: p.muted),
  );
}
