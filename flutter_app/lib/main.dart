import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

import 'platform_bridge.dart';

void main() {
  runApp(const NetworkConsoleApp());
}

class NetworkConsoleApp extends StatelessWidget {
  const NetworkConsoleApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Network Console',
      theme: ThemeData(
        colorSchemeSeed: Colors.lightBlue,
        brightness: Brightness.dark,
        useMaterial3: true,
      ),
      home: const ConsoleHomePage(),
    );
  }
}

class ConsoleHomePage extends StatefulWidget {
  const ConsoleHomePage({super.key});

  @override
  State<ConsoleHomePage> createState() => _ConsoleHomePageState();
}

class _ConsoleHomePageState extends State<ConsoleHomePage> {
  final _bridge = PlatformCoreBridge();

  String? _controlUrl;
  String? _token;
  String _localId = 'Not started';
  String _overlayIp = '-';
  String _statusMsg = 'Idle';
  List<dynamic> _sessions = [];
  List<dynamic> _shares = [];
  String _inviteToken = '';
  String _wasmQrJson = '';

  final _brokerCtrl = TextEditingController();
  final _userCtrl = TextEditingController();
  final _passCtrl = TextEditingController();
  final _localDaemonUrlCtrl = TextEditingController();
  final _localDaemonTokenCtrl = TextEditingController();
  final _peerIdCtrl = TextEditingController();
  final _remoteAddrCtrl = TextEditingController();
  final _remoteShareCtrl = TextEditingController();
  final _remotePathCtrl = TextEditingController();
  final _localShareCtrl = TextEditingController();
  final _localPathCtrl = TextEditingController();

  @override
  void dispose() {
    _bridge.disposeSync();
    _brokerCtrl.dispose();
    _userCtrl.dispose();
    _passCtrl.dispose();
    _localDaemonUrlCtrl.dispose();
    _localDaemonTokenCtrl.dispose();
    _peerIdCtrl.dispose();
    _remoteAddrCtrl.dispose();
    _remoteShareCtrl.dispose();
    _remotePathCtrl.dispose();
    _localShareCtrl.dispose();
    _localPathCtrl.dispose();
    super.dispose();
  }

  Map<String, String> get _headers => {
        'Authorization': 'Bearer ${_token ?? ''}',
        'Content-Type': 'application/json',
      };

  Future<void> _startCore() async {
    setState(() => _statusMsg = 'Starting Network Core...');
    try {
      if (_bridge.isWeb) {
        if (_localDaemonUrlCtrl.text.trim().isNotEmpty) {
          _controlUrl = _localDaemonUrlCtrl.text.trim();
          _token = _localDaemonTokenCtrl.text.trim();
          await _refresh();
          setState(() => _statusMsg = 'Connected to Local Daemon $_controlUrl');
          return;
        }
        final qr = await _bridge.generateWasmQR(_brokerCtrl.text.trim());
        setState(() {
          _wasmQrJson = qr;
          _statusMsg = 'WASM Bootstrap QR ready — scan with mobile/desktop approver';
        });
        return;
      }

      final info = await _bridge.startNativeCore(
        brokerUrl: _brokerCtrl.text.trim(),
        username: _userCtrl.text.trim(),
        password: _passCtrl.text.trim(),
      );
      _applyStartupInfo(info);
      await _refresh();
    } catch (e) {
      setState(() => _statusMsg = 'Start error: $e');
    }
  }

  void _applyStartupInfo(Map<String, dynamic> info) {
    setState(() {
      _controlUrl = info['control_url'] as String?;
      _token = info['token'] as String?;
      _localId = (info['local_id'] as String?) ?? '-';
      _overlayIp = (info['overlay_ip'] as String?) ?? '-';
      _statusMsg = 'Running at $_controlUrl';
    });
  }

  Future<void> _stopCore() async {
    await _bridge.stop();
    if (mounted) {
      setState(() {
        _controlUrl = null;
        _wasmQrJson = '';
        _statusMsg = 'Stopped';
      });
    }
  }

  Future<void> _refresh() async {
    if (_bridge.isWeb && _wasmQrJson.isNotEmpty && _controlUrl == null) {
      final raw = await _bridge.wasmStatus();
      final data = jsonDecode(raw) as Map<String, dynamic>;
      setState(() {
        _localId = (data['local_id'] as String?) ?? _localId;
        _overlayIp = (data['overlay_ip'] as String?) ?? _overlayIp;
        _sessions = (data['sessions'] as List?) ?? [];
      });
      return;
    }
    if (_controlUrl == null) return;
    try {
      final res = await http.get(Uri.parse('$_controlUrl/api/v1/status'), headers: _headers);
      final sh = await http.get(Uri.parse('$_controlUrl/api/v1/shares'), headers: _headers);
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        setState(() {
          _localId = (data['local_id'] as String?) ?? _localId;
          _overlayIp = (data['overlay_ip'] as String?) ?? _overlayIp;
          _sessions = (data['sessions'] as List?) ?? [];
          if (sh.statusCode == 200) {
            _shares = (jsonDecode(sh.body) as List?) ?? [];
          }
        });
      }
    } catch (e) {
      setState(() => _statusMsg = 'Refresh error: $e');
    }
  }

  Future<void> _pickAndShareFolder() async {
    if (_controlUrl == null) return;
    final pathOrUri = await _bridge.pickFolder(_shares.length + 1);
    if (pathOrUri == null || pathOrUri.isEmpty) return;

    final shareId = 'shared-${_shares.length + 1}';
    await http.post(
      Uri.parse('$_controlUrl/api/v1/shares'),
      headers: _headers,
      body: jsonEncode({'share_id': shareId, 'name': shareId, 'root': pathOrUri}),
    );
    await _refresh();
  }

  Future<void> _generateInvite() async {
    if (_controlUrl == null) return;
    final res = await http.post(Uri.parse('$_controlUrl/api/v1/pairing/invite'), headers: _headers, body: '{}');
    if (res.statusCode == 200) {
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      setState(() => _inviteToken = (data['token'] as String?) ?? '');
    }
  }

  Future<void> _connectPeer() async {
    if (_controlUrl == null || _peerIdCtrl.text.trim().isEmpty) return;
    final res = await http.post(
      Uri.parse('$_controlUrl/api/v1/peers/connect'),
      headers: _headers,
      body: jsonEncode({'peer_id': _peerIdCtrl.text.trim()}),
    );
    setState(() => _statusMsg = 'Connect: ${res.statusCode} ${res.body}');
    await _refresh();
  }

  Future<void> _copyRemoteToLocal() async {
    if (_controlUrl == null) return;
    final res = await http.post(
      Uri.parse('$_controlUrl/api/v1/transfer/copy'),
      headers: _headers,
      body: jsonEncode({
        'direction': 'pull',
        'peer_addr': _remoteAddrCtrl.text.trim(),
        'remote_share': _remoteShareCtrl.text.trim(),
        'remote_path': _remotePathCtrl.text.trim(),
        'local_share': _localShareCtrl.text.trim(),
        'local_path': _localPathCtrl.text.trim(),
      }),
    );
    setState(() => _statusMsg = 'Copy: ${res.statusCode} ${res.body}');
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Network Console'),
        actions: [
          IconButton(onPressed: _refresh, icon: const Icon(Icons.refresh)),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('Node ID: $_localId', style: Theme.of(context).textTheme.titleSmall),
                  Text('Overlay IP: $_overlayIp'),
                  Text('Status: $_statusMsg', style: const TextStyle(color: Colors.lightBlueAccent)),
                  const SizedBox(height: 12),
                  TextField(controller: _brokerCtrl, decoration: const InputDecoration(labelText: 'Signalling / Bootstrap WSS Broker URL')),
                  if (!_bridge.isWeb) ...[
                    TextField(controller: _userCtrl, decoration: const InputDecoration(labelText: 'Broker Username (optional)')),
                    TextField(controller: _passCtrl, obscureText: true, decoration: const InputDecoration(labelText: 'Broker Password (optional)')),
                  ] else ...[
                    TextField(controller: _localDaemonUrlCtrl, decoration: const InputDecoration(labelText: 'Local Daemon URL (optional, e.g. http://127.0.0.1:17777)')),
                    TextField(controller: _localDaemonTokenCtrl, decoration: const InputDecoration(labelText: 'Local Daemon Bearer Token (optional)')),
                  ],
                  const SizedBox(height: 12),
                  Row(
                    children: [
                      FilledButton(onPressed: _controlUrl == null && _wasmQrJson.isEmpty ? _startCore : null, child: const Text('Start Core')),
                      const SizedBox(width: 8),
                      OutlinedButton(onPressed: _controlUrl != null || _wasmQrJson.isNotEmpty ? _stopCore : null, child: const Text('Stop Core')),
                    ],
                  ),
                  if (_wasmQrJson.isNotEmpty) ...[
                    const SizedBox(height: 12),
                    const Text('Ephemeral QR Payload:', style: TextStyle(fontWeight: FontWeight.bold)),
                    SelectableText(_wasmQrJson),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('Pairing & Peers', style: Theme.of(context).textTheme.titleMedium),
                  const SizedBox(height: 8),
                  Row(
                    children: [
                      FilledButton.tonal(onPressed: _generateInvite, child: const Text('Generate Invite')),
                      const SizedBox(width: 8),
                      Expanded(child: SelectableText(_inviteToken, maxLines: 2)),
                    ],
                  ),
                  TextField(controller: _peerIdCtrl, decoration: const InputDecoration(labelText: 'Peer ID to Connect')),
                  const SizedBox(height: 8),
                  FilledButton(onPressed: _connectPeer, child: const Text('Connect Peer')),
                  const SizedBox(height: 8),
                  for (final s in _sessions) Text('${s['peer_id']} (${s['overlay_ip']}) — ${s['state']}'),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      Text('Shared Folders', style: Theme.of(context).textTheme.titleMedium),
                      FilledButton.tonal(onPressed: _pickAndShareFolder, child: const Text('Add Folder')),
                    ],
                  ),
                  for (final sh in _shares) Text('${sh['share_id']}: ${sh['root']}'),
                  const Divider(),
                  Text('Cross-Peer Copy/Paste', style: Theme.of(context).textTheme.titleSmall),
                  TextField(controller: _remoteAddrCtrl, decoration: const InputDecoration(labelText: 'Peer Addr (e.g. 100.64.0.2:8443)')),
                  TextField(controller: _remoteShareCtrl, decoration: const InputDecoration(labelText: 'Remote Share ID')),
                  TextField(controller: _remotePathCtrl, decoration: const InputDecoration(labelText: 'Remote File Path')),
                  TextField(controller: _localShareCtrl, decoration: const InputDecoration(labelText: 'Local Share ID')),
                  TextField(controller: _localPathCtrl, decoration: const InputDecoration(labelText: 'Local Destination Path')),
                  const SizedBox(height: 8),
                  FilledButton(onPressed: _copyRemoteToLocal, child: const Text('Copy to Local Share')),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}
