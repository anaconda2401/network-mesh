import 'dart:js_interop';

@JS('loadNetworkWasm')
external JSPromise _loadNetworkWasm();

@JS('networkWasmGenerateQR')
external JSPromise<JSString> _networkWasmGenerateQR(JSString bootstrapWssUrl);

@JS('networkWasmStatus')
external JSString _networkWasmStatus();

@JS('networkWasmStop')
external void _networkWasmStop();

class PlatformCoreBridge {
  bool get isWeb => true;
  bool get isAndroid => false;

  Future<Map<String, dynamic>> startNativeCore({
    required String brokerUrl,
    required String username,
    required String password,
  }) async {
    throw UnsupportedError('Use Local Daemon URL or Standalone WASM QR mode in browser');
  }

  Future<String> generateWasmQR(String bootstrapWssUrl) async {
    await _loadNetworkWasm().toDart;
    final res = await _networkWasmGenerateQR(bootstrapWssUrl.toJS).toDart;
    return res.toDart;
  }

  Future<String> wasmStatus() async => _networkWasmStatus().toDart;

  Future<void> stop() async {
    _networkWasmStop();
  }

  void disposeSync() {}

  Future<String?> pickFolder(int nextIndex) async => null;
}

