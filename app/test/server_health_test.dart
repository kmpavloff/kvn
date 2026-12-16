// The health of a server the admin cannot reach comes from its latest
// report held by a neighbour (server.status, health.via): the card says
// whose data it is and how old.

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/core/models.dart';
import 'package:kvn_app/l10n/app_localizations.dart';
import 'package:kvn_app/ui/format.dart';

void main() {
  test('health from a neighbour report', () {
    final h = ServerHealth.fromJson({
      'name': 'vps2',
      'problem': 'unreachable',
      'error': 'connection refused',
      'health': {
        'agent_version': 'v1',
        'xray_running': true,
        'via': {'node_id': '0123456789abcdef', 'name': 'vps1', 'report_time': '2026-12-16T10:00:00Z', 'age_sec': 40},
      },
    });
    expect(h.hasHealth, isTrue);
    expect(h.hasVia, isTrue);
    expect(h.viaName, 'vps1');
    expect(h.viaAgeSec, 40);
    final ru = lookupAppLocalizations(const Locale('ru'));
    final en = lookupAppLocalizations(const Locale('en'));
    expect(ru.serverVia(h.viaName, formatAge(ru, h.viaAgeSec)), 'По данным vps1, 40 с назад');
    expect(en.serverVia(h.viaName, formatAge(en, 750)), 'As reported by vps1 12 min ago');
    expect(formatAge(ru, 3 * 3600 + 5), '3 ч');
    expect(formatAge(ru, 2 * 86400), '2 дн.');
  });

  test('health read from the server itself', () {
    final h = ServerHealth.fromJson({
      'name': 'vps1',
      'health': {'agent_version': 'v1', 'xray_running': true},
    });
    expect(h.hasVia, isFalse);
  });
}
