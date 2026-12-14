// Host side of `flutter drive` for the integration tests: writes the
// screenshots and values the test reports (binding.reportData) into
// $KVN_IT_OUT (default build/integration), also when the test fails.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_driver/flutter_driver.dart';
import 'package:integration_test/common.dart';

Future<void> main() async {
  final driver = await FlutterDriver.connect();
  final raw = await driver.requestData(null, timeout: const Duration(minutes: 40));
  await driver.close();
  final response = Response.fromJson(raw);
  final data = response.data ?? const <String, dynamic>{};
  final out = Directory(Platform.environment['KVN_IT_OUT'] ?? 'build/integration')..createSync(recursive: true);
  final shots = (data['screenshots'] as Map?) ?? const {};
  for (final e in shots.entries) {
    File('${out.path}/${e.key}.png').writeAsBytesSync(base64Decode(e.value as String));
  }
  final values = (data['values'] as Map?) ?? const {};
  File('${out.path}/values.json').writeAsStringSync(const JsonEncoder.withIndent('  ').convert(values));
  stdout.writeln('integration: ${shots.length} screenshots, ${values.length} values -> ${out.path}');
  if (response.allTestsPassed) {
    stdout.writeln('All tests passed.');
    exit(0);
  }
  stdout.writeln('Failure details:\n${response.formattedFailureDetails}');
  exit(1);
}
