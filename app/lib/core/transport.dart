import 'dart:async';

import 'package:flutter/services.dart';

/// The raw bridge to the Go core (docs/M2.md, section 2): JSON strings in
/// and out. The platform side runs calls off the UI thread and delivers
/// events on the main thread.
abstract class CoreTransport {
  /// Opens the core (storage key from Keychain/Keystore, private
  /// directory); returns a response envelope. [dataDir] is honored by debug
  /// builds only: integration tests run in a separate data directory.
  Future<String> open({String? dataDir});

  /// `Call(method, requestJSON)`; returns the response envelope.
  Future<String> call(String method, String requestJson);

  /// Makes the files for setting up servers available to the core
  /// (Android unpacks them from the APK); returns a response envelope.
  Future<String> prepareAdminAssets();

  /// The core's events (`{"seq","type","time","data"}`), in order.
  Stream<String> get events;
}

/// [CoreTransport] over the "kvn/core" method channel and the
/// "kvn/core/events" event channel.
class ChannelTransport implements CoreTransport {
  ChannelTransport({
    MethodChannel methods = const MethodChannel('kvn/core'),
    EventChannel events = const EventChannel('kvn/core/events'),
  }) : _methods = methods, // ignore: prefer_initializing_formals
       _events = events; // ignore: prefer_initializing_formals

  final MethodChannel _methods;
  final EventChannel _events;
  Stream<String>? _stream;

  @override
  Future<String> open({String? dataDir}) => _invoke('open', {'dataDir': dataDir});

  @override
  Future<String> call(String method, String requestJson) => _invoke('call', {'method': method, 'request': requestJson});

  @override
  Future<String> prepareAdminAssets() => _invoke('prepareAdminAssets');

  @override
  Stream<String> get events => _stream ??= _events.receiveBroadcastStream().map((e) => e as String);

  Future<String> _invoke(String name, [Object? args]) async {
    final out = await _methods.invokeMethod<String>(name, args);
    return out ?? '{"error":{"code":"internal","message":"empty bridge response"}}';
  }
}
