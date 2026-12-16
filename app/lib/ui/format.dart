import 'package:intl/intl.dart';

import '../l10n/app_localizations.dart';

/// "1,5 ГБ" / "1.5 GB" (decimal units, as the core counts quotas).
String formatBytes(AppLocalizations l, int bytes) {
  const step = 1000;
  final units = [l.unitB, l.unitKB, l.unitMB, l.unitGB, l.unitTB];
  var v = bytes.toDouble();
  var i = 0;
  while (v >= step && i < units.length - 1) {
    v /= step;
    i++;
  }
  final f = NumberFormat.decimalPattern(l.localeName)
    ..minimumFractionDigits = 0
    ..maximumFractionDigits = i == 0 || v >= 100 ? 0 : 1;
  final n = f.format(v);
  return '$n ${units[i]}';
}

String formatDate(AppLocalizations l, DateTime t) => DateFormat.yMMMd(l.localeName).format(t.toLocal());

String formatDateTime(AppLocalizations l, DateTime t) => DateFormat.yMMMd(l.localeName).add_Hm().format(t.toLocal());

/// "декабрь 2026" for a period "2026-12".
String formatPeriod(AppLocalizations l, String period) {
  final t = DateTime.tryParse('$period-01');
  if (t == null) return period;
  return DateFormat.yMMMM(l.localeName).format(t);
}

/// "40 с", "12 мин" — a short age, for "… назад".
String formatAge(AppLocalizations l, int seconds) {
  final d = Duration(seconds: seconds < 0 ? 0 : seconds);
  if (d.inDays > 0) return l.ageDays(d.inDays);
  if (d.inHours > 0) return l.ageHours(d.inHours);
  if (d.inMinutes > 0) return l.ageMinutes(d.inMinutes);
  return l.ageSeconds(d.inSeconds);
}

String formatDuration(AppLocalizations l, int seconds) {
  final d = Duration(seconds: seconds);
  if (d.inDays > 0) return l.durationDays(d.inDays);
  if (d.inHours > 0) return l.durationHours(d.inHours);
  return l.durationMinutes(d.inMinutes);
}
