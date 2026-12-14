# Network Mesh

A vendor-agnostic, zero-trust, peer-to-peer overlay mesh network (`100.64.0.0/24`), mountable virtual storage, and cross-platform **Network Console** built with **Go** (`wireguard-go` + `gVisor netstack` + `pion/ice` + `pion/webrtc`) and **Flutter**.

## Architecture

The codebase follows **Hexagonal Architecture (Ports & Adapters)** and **Dependency Inversion** (see [AGENTS.md](AGENTS.md) and [docs/ARCHITECTURE_NOTES.md](docs/ARCHITECTURE_NOTES.md)):

- `internal/domain/` — Pure business logic & state machines (`identity`, `mesh`, `bootstrap`, `session`, `errors.go`) with zero third-party imports.
- `internal/ports/` — Consumer-defined interface contracts (`SignallingBroker`, `PacketTransportAgent`, `OverlayNetwork`, `SandboxedFS`, `RemoteShareClient`, `AtomicStateStore`).
- `internal/application/` — Use-case orchestrators (`MeshOrchestrator`, `TransportRouter` with `WebRTC -> WireGuard -> MQTT` failover, `BootstrapService`, `TrustService`, `TransferService`, `MountSyncService`, `ControlService`).
- `internal/adapters/` — Isolated infrastructure adapters (`mqtt`, `ice_udp`, `webrtc_dc`, `wireguard`, `fs_local`, `webdav_http`, `webdav_mount`, `storage_file`, `storage_mem`, `console_ui`, `mock`).
- `cmd/networkd/` — Native daemon composition root (`windows/amd64`, `linux/amd64`, `android/arm64` Termux).
- `cmd/network-wasm/` — Browser WASM composition root (`GOOS=js GOARCH=wasm`).
- `pkg/mobile/` — `gomobile`-compatible Android AAR facade (`BridgeNode`, `StorageBridge`).
- `flutter_app/` — Unified **Network Console** client for **Web/WASM (GitHub Pages)**, **Windows Desktop**, and **Android APK (API 28+)**.

## Quick Start

### 1. Configure Environment
Copy `.env.example` to `.env` (or `.env.local`) and fill in your MQTT broker credentials and `NODE_NAME`.

### 2. Run Native Daemon (`networkd`)
```bash
go run ./cmd/networkd
```
`networkd` prints the authenticated **Network Console** URL (`http://127.0.0.1:<port>/?token=<token>`), local WebDAV mount gateway URL, and SOCKS5 proxy address.

### 3. Build Targets
- **Go Tests:** `go test ./...`
- **Windows Daemon:** `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o flutter_app/windows/networkd.exe ./cmd/networkd`
- **Termux / Linux:** `CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -ldflags="-checklinkname=0" -o networkd ./cmd/networkd`
- **Android AAR:** `gomobile bind -target=android/arm64 -androidapi=28 -ldflags="-checklinkname=0" -o flutter_app/android/app/libs/network_core.aar ./pkg/mobile`
- **Browser WASM + Flutter Web:**
  ```bash
  GOOS=js GOARCH=wasm go build -o flutter_app/web/network.wasm ./cmd/network-wasm
  cd flutter_app && flutter build web --release
  ```

