import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'errors.dart';
import 'transport.dart';

export 'errors.dart';

/// An event of the core (docs/CORE-API.md, section 4).
class CoreEvent {
  CoreEvent({required this.seq, required this.type, required this.time, required this.data});

  factory CoreEvent.fromJson(Map<String, dynamic> j) => CoreEvent(
    seq: (j['seq'] as num?)?.toInt() ?? 0,
    type: j['type'] as String? ?? '',
    time: DateTime.tryParse(j['time'] as String? ?? ''),
    data: (j['data'] as Map?)?.cast<String, dynamic>() ?? const {},
  );

  final int seq;
  final String type;
  final DateTime? time;
  final Map<String, dynamic> data;
}

/// The result of a synchronous call with its log lines.
class CallResult {
  CallResult(this.result, this.log, {this.network = '', this.clusterId = ''});

  final Map<String, dynamic> result;
  final List<String> log;

  /// The managed network the call worked on (`network`, `cluster_id` of
  /// the envelope); empty for calls that are not about one.
  final String network;
  final String clusterId;
}

/// One `operation.progress` event of a long operation.
sealed class OperationProgress {
  const OperationProgress();

  static OperationProgress? fromData(Map<String, dynamic> d) {
    final step = d['step'];
    if (step is Map) {
      return StepProgress(
        step: step['step'] as String? ?? '',
        title: step['title'] as String? ?? '',
        status: step['status'] as String? ?? '',
        message: step['message'] as String? ?? '',
        messageId: step['message_id'] as String? ?? '',
        messageArgs: {for (final e in ((step['message_args'] as Map?) ?? const {}).entries) '${e.key}': '${e.value}'},
        server: step['server'] as String? ?? '',
      );
    }
    final dl = d['download'];
    if (dl is Map) {
      return DownloadProgress(
        asset: dl['asset'] as String? ?? '',
        done: (dl['done'] as num?)?.toInt() ?? 0,
        total: (dl['total'] as num?)?.toInt() ?? -1,
      );
    }
    final join = d['join'];
    if (join is Map) {
      return JoinProgress(state: join['state'] as String? ?? '', node: join['node'] as String? ?? '');
    }
    final log = d['log'];
    if (log is String) return LogProgress(log);
    return null;
  }
}

/// A step of server setup or recovery; [status] is `running`, `done`,
/// `skipped`, `warning`, `failed` or `progress`.
class StepProgress extends OperationProgress {
  const StepProgress({
    required this.step,
    required this.title,
    required this.status,
    required this.message,
    this.messageId = '',
    this.messageArgs = const {},
    this.server = '',
  });

  final String step;

  /// The core's English title and message (shown when the app has no
  /// translation, see stepTitle and stepMessage).
  final String title;
  final String status;
  final String message;

  /// What [message] says, for the app's own text (docs/CORE-API.md,
  /// section 4, "Сообщения шагов"); empty for a message without an ID.
  final String messageId;
  final Map<String, String> messageArgs;

  /// The server of the step in operations over several servers
  /// (server.upgrade, cluster.recover); empty in server.add.
  final String server;
}

/// A progress or warning line (e.g. trusting a host key on first use).
class LogProgress extends OperationProgress {
  const LogProgress(this.text);

  final String text;
}

/// The wait of `admin.join_wait` ([state]: `waiting` — the servers answer,
/// no confirmation yet; `unreachable` — no server of the invitation
/// answers; `granted` — the server [node] accepted this device's key;
/// `syncing` — the records come from it).
class JoinProgress extends OperationProgress {
  const JoinProgress({required this.state, this.node = ''});

  final String state;
  final String node;
}

/// Download of an xray archive; [total] is -1 when unknown.
class DownloadProgress extends OperationProgress {
  const DownloadProgress({required this.asset, required this.done, required this.total});

  final String asset;
  final int done;
  final int total;
}

/// A running long operation (`server.add`, `cluster.recover`,
/// `xray.prepare`) with an ID chosen by the app before the call, so no
/// event is missed even if it arrives before the call returns.
class Operation {
  Operation._(this.id, this.method, this._core);

  final String id;
  final String method;
  final KvnCore _core;

  /// The managed network the operation works on (from the response to
  /// its start and its events); empty if it is not about one.
  String network = '';
  String clusterId = '';
  final _progress = StreamController<OperationProgress>.broadcast();
  final _result = Completer<Map<String, dynamic>>();
  final List<OperationProgress> _history = [];

  /// Progress events as they come.
  Stream<OperationProgress> get progress => _progress.stream;

  /// Every progress event so far.
  List<OperationProgress> get history => List.unmodifiable(_history);

  /// Completes with the result, or with a [CoreException] (code
  /// `cancelled` after [cancel]).
  Future<Map<String, dynamic>> get result => _result.future;

  bool get isFinished => _result.isCompleted;

  /// Asks the core to cancel; the operation then fails with `cancelled`.
  Future<void> cancel() async {
    if (isFinished) return;
    try {
      await _core.call('operation.cancel', {'operation_id': id});
    } on CoreException catch (e) {
      // Already finished: the end event is on its way.
      if (e.code != ErrorCode.notFound) rethrow;
    }
  }

  void _add(OperationProgress p) {
    if (isFinished) return;
    _history.add(p);
    _progress.add(p);
  }

  void _finish(Map<String, dynamic>? result, CoreException? error) {
    if (isFinished) return;
    if (error != null) {
      _result.completeError(error);
      // Nobody may be awaiting [result] (e.g. the UI listens to progress
      // only); do not report the error as unhandled.
      _result.future.ignore();
    } else {
      _result.complete(result ?? const {});
    }
    _progress.close();
  }
}

/// Typed client of the core: decodes the response envelope, maps error
/// codes to [CoreException]s, parses events and tracks operations.
class KvnCore {
  KvnCore(this._transport, {Random? random}) : _random = random ?? Random.secure() {
    _sub = _transport.events.listen(_onEvent, onError: (_) {});
  }

  final CoreTransport _transport;
  final Random _random;
  late final StreamSubscription<String> _sub;
  final _events = StreamController<CoreEvent>.broadcast();
  final _failures = StreamController<CoreException>.broadcast();
  final Map<String, Operation> _ops = {};

  /// All events of the core.
  Stream<CoreEvent> get events => _events.stream;

  /// Every error of a call or an operation, as it happens: the app
  /// watches for codes that concern it as a whole (`admin_key_refused`).
  Stream<CoreException> get failures => _failures.stream;

  /// Opens the core; returns platform info (`platform`, `base_dir`,
  /// `xray_bundled`).
  Future<Map<String, dynamic>> open({String? dataDir}) async =>
      decodeEnvelope(await _transport.open(dataDir: dataDir)).result;

  /// Prepares the files for setting up servers (see [CoreTransport]).
  Future<Map<String, dynamic>> prepareAdminAssets() async =>
      decodeEnvelope(await _transport.prepareAdminAssets()).result;

  /// Calls a method; throws [CoreException] on an error response.
  Future<Map<String, dynamic>> call(String method, [Map<String, Object?>? params]) async =>
      (await callWithLog(method, params)).result;

  /// Like [call], also returning the log lines of the call.
  Future<CallResult> callWithLog(String method, [Map<String, Object?>? params]) async {
    final raw = await _transport.call(method, jsonEncode(params ?? const {}));
    try {
      return decodeEnvelope(raw);
    } on CoreException catch (e) {
      if (!_failures.isClosed) _failures.add(e);
      rethrow;
    }
  }

  /// Starts a long operation. Errors of the request itself (e.g. `busy`,
  /// `bad_request`) complete [Operation.result] with a [CoreException].
  Operation start(String method, Map<String, Object?> params) {
    final id = 'app-${_hex(6)}';
    final op = Operation._(id, method, this);
    _ops[id] = op;
    () async {
      try {
        final r = await callWithLog(method, {...params, 'operation_id': id});
        if (op.network.isEmpty) {
          op.network = r.network;
          op.clusterId = r.clusterId;
        }
      } on CoreException catch (e) {
        _ops.remove(id);
        op._finish(null, e);
      } catch (e) {
        _ops.remove(id);
        op._finish(null, CoreException('internal', '$e'));
      }
    }();
    return op;
  }

  Future<void> dispose() async {
    await _sub.cancel();
    await _events.close();
    await _failures.close();
  }

  void _onEvent(String raw) {
    final CoreEvent ev;
    try {
      ev = CoreEvent.fromJson((jsonDecode(raw) as Map).cast<String, dynamic>());
    } catch (_) {
      return;
    }
    if (ev.type.startsWith('operation.')) {
      final op = _ops[ev.data['operation_id']];
      if (op != null) {
        if (ev.data['network'] case final String n when n.isNotEmpty) {
          op.network = n;
          op.clusterId = ev.data['cluster_id'] as String? ?? op.clusterId;
        }
        switch (ev.type) {
          case 'operation.progress':
            final p = OperationProgress.fromData(ev.data);
            if (p != null) op._add(p);
          case 'operation.done':
            _ops.remove(op.id);
            op._finish((ev.data['result'] as Map?)?.cast<String, dynamic>(), null);
          case 'operation.failed':
            _ops.remove(op.id);
            final err = (ev.data['error'] as Map?) ?? const {};
            final e = CoreException(
              err['code'] as String? ?? 'failed',
              err['message'] as String? ?? '',
              network: ev.data['network'] as String? ?? '',
              clusterId: ev.data['cluster_id'] as String? ?? '',
              limit: ErrorLimit.fromJson(err['limit']),
            );
            if (!_failures.isClosed) _failures.add(e);
            op._finish(null, e);
        }
      }
    }
    _events.add(ev);
  }

  String _hex(int bytes) => List.generate(bytes, (_) => _random.nextInt(256).toRadixString(16).padLeft(2, '0')).join();
}

/// Decodes a response envelope: `{"result": ...}` or
/// `{"error": {"code", "message"}}`, with an optional `log` and, for calls
/// about a managed network, `network` and `cluster_id`.
CallResult decodeEnvelope(String raw) {
  final Object? decoded;
  try {
    decoded = jsonDecode(raw);
  } on FormatException {
    throw CoreException('internal', 'the core returned invalid JSON');
  }
  if (decoded is! Map) throw CoreException('internal', 'the core returned a non-object');
  final log = (decoded['log'] as List?)?.whereType<String>().toList() ?? const <String>[];
  final network = decoded['network'] is String ? decoded['network'] as String : '';
  final clusterId = decoded['cluster_id'] is String ? decoded['cluster_id'] as String : '';
  final err = decoded['error'];
  if (err is Map) {
    throw CoreException(
      err['code'] as String? ?? 'failed',
      err['message'] as String? ?? '',
      log: log,
      network: network,
      clusterId: clusterId,
      limit: ErrorLimit.fromJson(err['limit']),
    );
  }
  final result = decoded['result'];
  return CallResult(
    result is Map ? result.cast<String, dynamic>() : <String, dynamic>{},
    log,
    network: network,
    clusterId: clusterId,
  );
}
