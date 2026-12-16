// Setup steps in the app's language: every step message ID of the core
// (docs/CORE-API.md, section 4, "Сообщения шагов"; TestCoreAPIDoc keeps
// the table in step with the Go sources) has a translation, and unknown
// steps and IDs fall back to the core's English text.
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/core/kvn_core.dart';
import 'package:kvn_app/l10n/app_localizations.dart';
import 'package:kvn_app/ui/messages.dart';

/// The rows of the table: ID → argument names.
Map<String, List<String>> _documented() {
  final doc = File('../docs/CORE-API.md').readAsStringSync();
  final row = RegExp(
    r'^\| `([a-z0-9_]+\.[a-z0-9_]+)` \| `(?:done|skipped|warning|failed|progress)` \| ([^|]*) \|',
    multiLine: true,
  );
  return {
    for (final m in row.allMatches(doc)) m[1]!: [for (final a in RegExp('`([a-z0-9_]+)`').allMatches(m[2]!)) a[1]!],
  };
}

void main() {
  final locales = [
    for (final c in ['en', 'ru']) lookupAppLocalizations(Locale(c)),
  ];

  test('every documented step message has a translation', () {
    final ids = _documented();
    expect(ids.length, greaterThan(60));
    for (final l in locales) {
      for (final MapEntry(key: id, value: names) in ids.entries) {
        // Values that cannot be mistaken for text of the translation.
        final args = {for (final n in names) n: n == 'bytes' ? '15200000' : '<$n>'};
        final text = stepMessageText(l, id, args);
        expect(text, isNotNull, reason: '${l.localeName}: $id');
        expect(text, isNot(contains('{')), reason: '${l.localeName}: $id: $text');
        expect(text!.trim(), isNotEmpty, reason: '${l.localeName}: $id');
      }
    }
  });

  test('values go into the text', () {
    final ru = locales[1];
    expect(
      stepMessageText(ru, 'connect.user', {'address': '203.0.113.5:22', 'user': 'admin'}),
      'Подключено к 203.0.113.5:22 как admin',
    );
    expect(stepMessageText(ru, 'xray.done', {'bytes': '15200000', 'version': 'Xray 26.11.9'}), contains('15,2 МБ'));
    expect(stepMessageText(ru, 'firewall.done', {'ports': '22,443'}), 'Открыты порты TCP: 22, 443');
    expect(stepMessageText(locales[0], 'records.done', {'sent': '3', 'new': '1'}), 'Sent: 3, new: 1');
  });

  test('unknown IDs and messages without an ID show the core text', () {
    final l = locales[1];
    const known = StepProgress(
      step: 'os',
      title: 'Check OS, architecture and ports',
      status: 'failed',
      message: 'unsupported OS centos 9 (need Debian 12+ or Ubuntu 22.04+)',
      messageId: 'os.unsupported',
      messageArgs: {'os': 'centos', 'version': '9'},
    );
    expect(stepMessage(l, known), startsWith('centos 9 не поддерживается'));
    const newer = StepProgress(
      step: 'quantum',
      title: 'Quantum check',
      status: 'done',
      message: 'all qubits fine',
      messageId: 'quantum.done',
    );
    expect(stepMessage(l, newer), 'all qubits fine');
    expect(stepTitle(l, newer.step, newer.title), 'Quantum check');
    const raw = StepProgress(
      step: 'packages',
      title: 'Update system',
      status: 'failed',
      message: 'E: dpkg was interrupted',
    );
    expect(stepMessage(l, raw), 'E: dpkg was interrupted');
    expect(stepTitle(l, 'packages', 'Update system'), 'Установка пакетов');
  });

  test('every step of server.add, server.upgrade and cluster.recover has a title', () {
    for (final l in locales) {
      for (final step in [...serverAddSteps, ...serverUpgradeSteps, 'reroot']) {
        expect(stepTitle(l, step, '\u0000'), isNot('\u0000'), reason: '${l.localeName}: $step');
      }
    }
  });

  test('step events carry the message ID and values', () {
    final p = OperationProgress.fromData({
      'operation_id': 'op-1',
      'step': {
        'step': 'os',
        'title': 'Check OS',
        'status': 'done',
        'message': 'Debian 12, amd64',
        'message_id': 'os.done',
        'message_args': {'os': 'Debian 12', 'arch': 'amd64'},
      },
    });
    expect(p, isA<StepProgress>());
    final s = p! as StepProgress;
    expect(s.messageId, 'os.done');
    expect(s.messageArgs, {'os': 'Debian 12', 'arch': 'amd64'});
    final old =
        OperationProgress.fromData({
              'step': {'step': 'os', 'title': 'Check OS', 'status': 'running'},
            })!
            as StepProgress;
    expect(old.messageId, '');
    expect(old.messageArgs, isEmpty);
  });
}
