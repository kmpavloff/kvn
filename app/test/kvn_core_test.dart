import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:kvn_app/core/kvn_core.dart';

import 'fakes.dart';

void main() {
  group('decodeEnvelope', () {
    test('result and log', () {
      final r = decodeEnvelope('{"result":{"id":"c-1"},"log":["delivered to 1 of 1 servers"]}');
      expect(r.result, {'id': 'c-1'});
      expect(r.log, ['delivered to 1 of 1 servers']);
    });

    test('error maps the code', () {
      expect(
        () => decodeEnvelope('{"error":{"code":"device_limit","message":"limit"},"log":["x"]}'),
        throwsA(
          isA<CoreException>()
              .having((e) => e.code, 'code', ErrorCode.deviceLimit)
              .having((e) => e.message, 'message', 'limit')
              .having((e) => e.log, 'log', ['x']),
        ),
      );
    });

    test('unknown code keeps the raw code', () {
      expect(
        () => decodeEnvelope('{"error":{"code":"brand_new","message":""}}'),
        throwsA(
          isA<CoreException>()
              .having((e) => e.code, 'code', ErrorCode.unknown)
              .having((e) => e.rawCode, 'raw', 'brand_new'),
        ),
      );
    });

    test('invalid JSON is an internal error', () {
      expect(
        () => decodeEnvelope('not json'),
        throwsA(isA<CoreException>().having((e) => e.code, 'code', ErrorCode.internal)),
      );
      expect(() => decodeEnvelope('[1]'), throwsA(isA<CoreException>()));
    });

    test('every code of docs/CORE-API.md is known', () {
      // The table of section 2: rows "| `code` | ... |".
      final doc = File('../docs/CORE-API.md').readAsStringSync();
      final section = doc.substring(doc.indexOf('## 2.'), doc.indexOf('## 3.'));
      final codes = RegExp(r'^\| `([a-z_]+)` \|', multiLine: true).allMatches(section).map((m) => m.group(1)!).toList();
      expect(codes.length, greaterThan(30));
      for (final c in codes) {
        expect(ErrorCode.fromWire(c), isNot(ErrorCode.unknown), reason: c);
        expect(ErrorCode.fromWire(c).wire, c);
      }
    });
  });

  group('KvnCore.call', () {
    test('sends the request as JSON and returns the result', () async {
      final t = FakeTransport({
        'client.add': (r) => {'id': 'c-1', 'name': r['name']},
      });
      final core = KvnCore(t);
      expect(await core.call('client.add', {'name': 'alice', 'max_devices': 2}), {'id': 'c-1', 'name': 'alice'});
      expect(t.requestsOf('client.add').single, {'name': 'alice', 'max_devices': 2});
    });

    test('no params is {}', () async {
      final t = FakeTransport({
        'cluster.state': (r) => {'initialized': r.isEmpty},
      });
      expect(await KvnCore(t).call('cluster.state'), {'initialized': true});
    });

    test('error response throws', () async {
      final t = FakeTransport({'client.resume': (_) => throw FakeError('client_revoked', 'revoked')});
      expect(
        KvnCore(t).call('client.resume', {'client': 'a'}),
        throwsA(isA<CoreException>().having((e) => e.code, 'code', ErrorCode.clientRevoked)),
      );
    });
  });

  group('events', () {
    test('parsed in order; garbage dropped', () async {
      final t = FakeTransport();
      final core = KvnCore(t);
      final got = <CoreEvent>[];
      core.events.listen(got.add);
      t.emit('vpn.state', {'state': 'running'});
      t.emitRaw('not json');
      t.emit('vpn.stats', {'uplink': 1, 'downlink': 2});
      await Future<void>.delayed(Duration.zero);
      expect(got.map((e) => e.type), ['vpn.state', 'vpn.stats']);
      expect(got[0].seq, 1);
      expect(got[1].data['downlink'], 2);
    });
  });

  group('operations', () {
    test('progress then done; the app chooses the ID before the call', () async {
      late FakeTransport t;
      t = FakeTransport({
        'server.add': (r) {
          final id = r['operation_id'] as String;
          // Events may arrive before Call returns.
          t.emit('operation.started', {'operation_id': id, 'method': 'server.add'});
          t.emit('operation.progress', {
            'operation_id': id,
            'step': {'step': 'connect', 'title': 'Connect', 'status': 'running', 'message': ''},
          });
          t.emit('operation.progress', {'operation_id': id, 'log': 'trusting host key SHA256:abc on first use'});
          t.emit('operation.progress', {
            'operation_id': id,
            'download': {'asset': 'Xray-linux-64.zip', 'done': 10, 'total': 100},
          });
          t.emit('operation.progress', {'operation_id': 'other', 'log': 'not ours'});
          scheduleMicrotask(
            () => t.emit('operation.done', {
              'operation_id': id,
              'method': 'server.add',
              'result': {'name': 'vps1'},
            }),
          );
          return {'operation_id': id};
        },
      });
      final core = KvnCore(t);
      final op = core.start('server.add', {'host': 'h', 'password': 'p'});
      final progress = <OperationProgress>[];
      op.progress.listen(progress.add);
      expect(await op.result, {'name': 'vps1'});
      final req = t.requestsOf('server.add').single;
      expect(req['operation_id'], op.id);
      expect(op.id, startsWith('app-'));
      expect(req['host'], 'h');
      expect(op.history.length, 3);
      expect(op.history[0], isA<StepProgress>().having((s) => s.step, 'step', 'connect'));
      expect(op.history[1], isA<LogProgress>());
      expect(op.history[2], isA<DownloadProgress>().having((d) => d.total, 'total', 100));
      expect(op.isFinished, isTrue);
    });

    test('failed event completes with the error', () async {
      late FakeTransport t;
      t = FakeTransport({
        'server.add': (r) {
          scheduleMicrotask(
            () => t.emit('operation.failed', {
              'operation_id': r['operation_id'],
              'method': 'server.add',
              'error': {'code': 'ssh_auth_failed', 'message': 'denied'},
            }),
          );
          return {'operation_id': r['operation_id']};
        },
      });
      final op = KvnCore(t).start('server.add', {'host': 'h'});
      await expectLater(
        op.result,
        throwsA(isA<CoreException>().having((e) => e.code, 'code', ErrorCode.sshAuthFailed)),
      );
    });

    test('synchronous error of the request', () async {
      final t = FakeTransport({'server.add': (_) => throw FakeError('busy', 'already running')});
      final op = KvnCore(t).start('server.add', {'host': 'h'});
      await expectLater(op.result, throwsA(isA<CoreException>().having((e) => e.code, 'code', ErrorCode.busy)));
    });

    test('cancel asks the core; the operation ends with cancelled', () async {
      late FakeTransport t;
      t = FakeTransport({
        'server.add': (r) => {'operation_id': r['operation_id']},
        'operation.cancel': (r) {
          scheduleMicrotask(
            () => t.emit('operation.failed', {
              'operation_id': r['operation_id'],
              'method': 'server.add',
              'error': {'code': 'cancelled', 'message': 'cancelled'},
            }),
          );
          return {'operation_id': r['operation_id'], 'cancelling': true};
        },
      });
      final op = KvnCore(t).start('server.add', {'host': 'h'});
      await Future<void>.delayed(Duration.zero);
      await op.cancel();
      await expectLater(op.result, throwsA(isA<CoreException>().having((e) => e.code, 'code', ErrorCode.cancelled)));
      expect(t.requestsOf('operation.cancel').single['operation_id'], op.id);
      // Cancelling a finished operation is a no-op.
      await op.cancel();
      expect(t.requestsOf('operation.cancel').length, 1);
    });

    test('cancel after the core finished (not_found) is not an error', () async {
      final t = FakeTransport({
        'server.add': (r) => {'operation_id': r['operation_id']},
        'operation.cancel': (_) => throw FakeError('not_found', 'finished'),
      });
      final op = KvnCore(t).start('server.add', {'host': 'h'});
      await Future<void>.delayed(Duration.zero);
      await op.cancel();
    });
  });
}
