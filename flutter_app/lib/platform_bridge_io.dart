import 'dart:convert';
import 'dart:io';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/services.dart';

class PlatformCoreBridge {
  static const _androidChannel = MethodChannel('network_console/core');
  Process? _daemonProc;

  bool get isWeb => false;
  bool get isAndroid => Platform.isAndroid;

  Future<Map<String, dynamic>> startNativeCore({
    required String brokerUrl,
    required String username,
    required String password,
  }) async {
    if (Platform.isWindows) {
      final exeDir = File(Platform.resolvedExecutable).parent.path;
      final daemonPath = '$exeDir\\networkd.exe';
      final args = <String>['-ipc-addr', '127.0.0.1:0'];
      if (brokerUrl.isNotEmpty) args.addAll(['-mqtt-broker', brokerUrl]);
      if (username.isNotEmpty) args.addAll(['-mqtt-user', username]);
      if (password.isNotEmpty) args.addAll(['-mqtt-pass', password]);

      _daemonProc = await Process.start(daemonPath, args);
      final firstLine = await _daemonProc!.stdout
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .first;
      return jsonDecode(firstLine) as Map<String, dynamic>;
    }
    if (Platform.isAndroid) {
      final cfg = jsonEncode({
        'mqtt_broker_url': brokerUrl,
        'mqtt_username': username,
        'mqtt_password': password,
        'stun_servers': ['stun:stun.l.google.com:19302'],
      });
      final raw = await _androidChannel.invokeMethod<String>(
        'startCore',
        {'configJson': cfg},
      );
      if (raw != null) {
        return jsonDecode(raw) as Map<String, dynamic>;
      }
    }
    throw UnsupportedError('Unsupported native platform');
  }

  Future<String> generateWasmQR(String bootstrapWssUrl) async {
    throw UnsupportedError('WASM mode is only available in browser');
  }

  Future<String> wasmStatus() async => '{}';

  Future<void> stop() async {
    _daemonProc?.kill();
    _daemonProc = null;
    if (Platform.isAndroid) {
      try {
        await _androidChannel.invokeMethod('stopCore');
      } catch (_) {}
    }
  }

  void disposeSync() {
    _daemonProc?.kill();
    _daemonProc = null;
    if (Platform.isAndroid) {
      _androidChannel.invokeMethod('stopCore').catchError((_) => null);
    }
  }

  Future<String?> pickFolder(int nextIndex) async {
    if (Platform.isAndroid) {
      final uri = await _androidChannel.invokeMethod<String>('pickSafDirectory');
      if (uri != null) {
        await _androidChannel.invokeMethod('registerSafShare', {
          'shareId': 'shared-$nextIndex',
          'uri': uri,
        });
      }
      return uri;
    }
    return getDirectoryPath();
  }
}

