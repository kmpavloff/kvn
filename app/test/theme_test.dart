import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/ui/theme.dart';
import 'package:material_ui/material_ui.dart';

/// WCAG 2.x contrast ratio of two opaque colours.
double contrast(Color a, Color b) {
  final la = a.computeLuminance();
  final lb = b.computeLuminance();
  return (la > lb ? la + 0.05 : lb + 0.05) / (la > lb ? lb + 0.05 : la + 0.05);
}

void main() {
  for (final b in Brightness.values) {
    test('${b.name}: text contrast is WCAG AA', () {
      final p = KvnPalette.of(b);
      final scheme = kvnTheme(b).colorScheme;
      // Body text: 4.5:1.
      final text = <String, (Color, Color)>{
        'text on background': (p.text, p.background),
        'text on card': (p.text, p.card),
        'text on raised': (p.text, p.raised),
        'muted on background': (p.muted, p.background),
        'muted on card': (p.muted, p.card),
        'muted on raised': (p.muted, p.raised),
        'primary on background': (p.primary, p.background),
        'primary on card': (p.primary, p.card),
        'on primary': (p.onPrimary, p.primary),
        'on accent soft': (p.onAccentSoft, p.accentSoft),
        'good on card': (p.good, p.card),
        'on good soft': (p.onGoodSoft, p.goodSoft),
        'warn on card': (p.warn, p.card),
        'on warn soft': (p.onWarnSoft, p.warnSoft),
        'bad on card': (p.bad, p.card),
        'on bad soft': (p.onBadSoft, p.badSoft),
        'on neutral soft': (p.onNeutralSoft, p.neutralSoft),
        'on error': (scheme.onError, scheme.error),
        'inverse': (scheme.onInverseSurface, scheme.inverseSurface),
      };
      for (final MapEntry(key: name, value: (fg, bg)) in text.entries) {
        expect(contrast(fg, bg), greaterThanOrEqualTo(4.5), reason: name);
      }
      // Control borders and status icons: 3:1.
      expect(contrast(p.outline, p.card), greaterThanOrEqualTo(3), reason: 'outline');
      expect(contrast(p.good, p.goodSoft), greaterThanOrEqualTo(3), reason: 'good icon on good soft');
      // The state dot and the ring of the connect button on the card.
      expect(contrast(p.warn, p.warnSoft), greaterThanOrEqualTo(3), reason: 'warn ring on warn soft');
      expect(contrast(p.good, p.card), greaterThanOrEqualTo(3), reason: 'good dot');
      expect(contrast(p.primary, p.card), greaterThanOrEqualTo(3), reason: 'primary dot');
    });
  }
}
