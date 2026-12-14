# Network Mesh — Architecture & Dependency Verification Notes

## 1. Verified Dependency Matrix

Verified against `pkg.go.dev`, `pub.dev`, upstream repositories, and `go doc` on Go `go1.27.4` (`windows/amd64`):

### Go Modules (`go.mod`)
| Module | Verified Version | Status | Key Packages & Verified Signatures |
| :--- | :--- | :--- | :--- |
| `golang.zx2c4.com/wireguard` | `v0.0.0-20261024220952-b3bc704ef0ee` | Active | `device.NewDevice`, `conn.Bind` (`Open`, `Close`, `SetMark`, `Send(bufs [][]byte, ep Endpoint) error`, `ParseEndpoint`, `BatchSize`), `tun/netstack.CreateNetTUN` |
| `github.com/pion/ice/v4` | `v4.4.10` | Active | `NewAgentWithOptions`, `Agent.GatherCandidates()`, `Agent.Dial`, `Agent.Accept` |
| `github.com/pion/webrtc/v4` | `v4.2.30` | Active | `NewPeerConnection`, `CreateDataChannel` (`Ordered`, `MaxRetransmits`), `js/wasm` compatible |
| `github.com/eclipse/paho.mqtt.golang` | `v1.5.2` | Active | `NewClientOptions()`, `NewClient`, `SetCustomOpenConnectionFn` (used for `js/wasm` `window.WebSocket` bridge) |
| `golang.org/x/crypto` | `v0.61.0` | Active | `chacha20poly1305.NewX`, `hkdf` |
| `golang.org/x/net` | `v0.65.0` | Active | `webdav.Handler`, `webdav.FileSystem`, `webdav.NewMemLS` |

### Flutter Packages (`flutter_app/pubspec.yaml`)
- `http: ^1.7.0`
- `file_selector: ^1.1.0`

## 2. Hexagonal Architecture & Package Boundaries

```text
internal/domain/        Pure business logic & state machines (zero third-party imports)
internal/ports/         Small consumer-defined interfaces (SignallingBroker, PacketTransportAgent, OverlayNetwork, SandboxedFS, AtomicStateStore)
internal/application/   Use-case orchestrators (MeshOrchestrator, TransportRouter, BootstrapService, TrustService, TransferService, MountSyncService, ControlService)
internal/adapters/      Isolated infrastructure adapters (mqtt, ice_udp, webrtc_dc, wireguard, fs_local, webdav_http, webdav_mount, storage_file, storage_mem, console_ui, mock)
cmd/networkd/           Native CLI/Daemon composition root
cmd/network-wasm/       Browser WASM composition root (GOOS=js GOARCH=wasm)
pkg/mobile/             gomobile-compatible Android AAR facade
flutter_app/            Unified Flutter Network Console (Web/WASM, Windows, Android APK)
```

## 3. Core Architectural Behaviors
1. **Equal Co-Admin Mesh:** Every enrolled peer receives `Role: ADMIN` in its signed `DeviceManifest`. Any active co-admin can sign new `TrustRecord`s and revoke peers with monotonic `Version uint64` enforcement.
2. **Automatic Multi-Layer Transport Failover (`TransportRouter`):** Transfers attempt Tier 1 (`WebRTC`), automatically fail over mid-transfer to Tier 2 (`WireGuard netstack` `100.64.0.x` HTTP/WebDAV) with `Range` byte-offset resumption and SHA-256 verification, while Tier 3 (`MQTT`) serves as the encrypted control plane.
3. **Browser WASM + QR Ephemeral Bootstrap:** Unconfigured browsers load `network.wasm` + `wasm_exec.js`, display a one-time `QRPayload`, receive an encrypted `HandoverPacket` (`X25519 + XChaCha20-Poly1305`) over ephemeral WSS MQTT, and tunnel WireGuard over unordered/unreliable `RTCDataChannel`.
4. **Default-Deny Sandboxed Storage & Virtual Drive Mounting:** `fs_local` enforces `filepath.EvalSymlinks` root containment; `webdav_mount` exposes `/peers/<peer_addr>/<share_id>/` on loopback for OS mounting (`net use Z:`, `gio mount`), and Android exposes `DocumentsProvider` + SAF `DocumentTree`.
