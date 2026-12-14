package mobile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"network/internal/adapters/console_ui"
	"network/internal/adapters/fs_local"
	"network/internal/adapters/ice_udp"
	"network/internal/adapters/mqtt"
	"network/internal/adapters/storage_file"
	"network/internal/adapters/webdav_http"
	"network/internal/adapters/wireguard"
	"network/internal/application"
	"network/internal/domain/identity"
	"network/internal/domain/mesh"
	"network/internal/ports"
)

// StorageBridge is a gomobile-compatible callback interface implemented by Kotlin (Android SAF).
type StorageBridge interface {
	ListDirJSON(shareID, relPath string) (string, error)
	StatJSON(shareID, relPath string) (string, error)
	ReadFileChunk(shareID, relPath string, offset int64, length int) ([]byte, error)
	WriteFileChunk(shareID, relPath string, offset int64, data []byte) error
	Mkdir(shareID, relPath string) error
}

type bridgeConfig struct {
	DataDir       string   `json:"data_dir"`
	MQTTBrokerURL string   `json:"mqtt_broker_url"`
	MQTTUsername  string   `json:"mqtt_username"`
	MQTTPassword  string   `json:"mqtt_password"`
	MeshNamespace string   `json:"mesh_namespace"`
	STUNServers   []string `json:"stun_servers"`
	AdminPubHex   string   `json:"admin_pub_hex"`
}

// BridgeNode is the gomobile-compatible entrypoint for Android.
type BridgeNode struct {
	mu      sync.Mutex
	cancel  context.CancelFunc
	orch    *application.MeshOrchestrator
	sig     ports.SignallingBroker
	tunnel  *wireguard.Tunnel
	localID string
}

// NewBridgeNode creates a new BridgeNode instance.
func NewBridgeNode() *BridgeNode {
	return &BridgeNode{}
}

// Start initializes the Go networking core and loopback ControlService, returning JSON
// with control_url, token, local_id, and overlay_ip.
func (b *BridgeNode) Start(configJSON string, storageBridge StorageBridge) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.cancel != nil {
		return "", fmt.Errorf("bridge node already started")
	}

	var cfg bridgeConfig
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return "", fmt.Errorf("invalid config json: %w", err)
	}
	if cfg.MeshNamespace == "" {
		cfg.MeshNamespace = "network-default"
	}

	store, err := storage_file.NewFileStore(cfg.DataDir)
	if err != nil {
		return "", err
	}
	kp, err := store.LoadIdentity()
	if err != nil {
		kp, err = identity.GenerateKeyPair()
		if err != nil {
			return "", err
		}
		if err := store.SaveIdentity(kp); err != nil {
			return "", err
		}
	}

	localID := identity.DeviceID(kp.Ed25519Public)
	overlayIP := identity.OverlayIPv4(kp.Ed25519Public)
	adminPub := kp.Ed25519Public
	if cfg.AdminPubHex != "" {
		decoded, err := hex.DecodeString(cfg.AdminPubHex)
		if err != nil || len(decoded) != ed25519.PublicKeySize {
			return "", fmt.Errorf("invalid admin public key hex")
		}
		adminPub = ed25519.PublicKey(decoded)
	}

	reg, err := mesh.NewRegistry(adminPub)
	if err != nil {
		return "", err
	}
	if recs, err := store.LoadTrustRecords(); err == nil {
		for _, r := range recs {
			_ = reg.ApplyRecord(r)
		}
	}

	addr, err := netip.ParseAddr(overlayIP)
	if err != nil {
		return "", err
	}
	tun, err := wireguard.NewTunnel(wireguard.TunnelConfig{
		PrivateKey:   kp.X25519Private.Bytes(),
		LocalAddress: addr,
		MTU:          1420,
	})
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithCancel(context.Background())

	var sig ports.SignallingBroker
	var orch *application.MeshOrchestrator
	if cfg.MQTTBrokerURL != "" {
		sig, err = mqtt.NewClient(ctx, ports.SignallingConfig{
			BrokerURL: cfg.MQTTBrokerURL,
			ClientID:  "net-mob-" + localID[:8],
			Username:  cfg.MQTTUsername,
			Password:  cfg.MQTTPassword,
		})
		if err != nil {
			cancel()
			_ = tun.Close()
			return "", err
		}

		cipher, err := mqtt.NewEnvelopeCipher(kp.X25519Private, 2*time.Minute)
		if err != nil {
			cancel()
			_ = sig.Close()
			_ = tun.Close()
			return "", err
		}
		iceFactory := func() (ports.PacketTransportAgent, error) {
			return ice_udp.NewAgent(ice_udp.Config{STUNServers: cfg.STUNServers})
		}
		orch, err = application.NewMeshOrchestrator(localID, cfg.MeshNamespace, reg, sig, cipher, tun, iceFactory)
		if err != nil {
			cancel()
			_ = sig.Close()
			_ = tun.Close()
			return "", err
		}
		if err := orch.Start(ctx); err != nil {
			cancel()
			_ = orch.Close()
			_ = sig.Close()
			_ = tun.Close()
			return "", err
		}
	}

	var sfs ports.SandboxedFS
	if storageBridge != nil {
		sfs = &safBridgeFS{bridge: storageBridge, shares: make(map[string]ports.ShareInfo)}
	} else {
		sfs = fs_local.NewLocalFS()
	}

	shareSrv, err := webdav_http.NewServer(sfs)
	if err != nil {
		cancel()
		_ = tun.Close()
		return "", err
	}
	if ln, err := tun.ListenTCP(&net.TCPAddr{IP: addr.AsSlice(), Port: 8443}); err == nil {
		go func() { _ = shareSrv.Serve(ctx, ln) }()
	}

	remoteClient := webdav_http.NewClient(tun.DialContext)
	transferSvc, _ := application.NewTransferService(sfs, remoteClient)
	trustSvc, _ := application.NewTrustService(reg, store)
	ctrl := application.NewControlService(
		localID, overlayIP, cfg.MQTTBrokerURL, cfg.MeshNamespace,
		kp.Ed25519Private, orch, trustSvc, reg, sfs, transferSvc, tun, console_ui.Handler(),
	)

	boundAddr, err := ctrl.Start(ctx, "127.0.0.1:0")
	if err != nil {
		cancel()
		_ = tun.Close()
		return "", err
	}

	b.cancel = cancel
	b.orch = orch
	b.sig = sig
	b.tunnel = tun
	b.localID = localID

	out, _ := json.Marshal(map[string]string{
		"control_url": "http://" + boundAddr,
		"token":       ctrl.AuthToken(),
		"local_id":    localID,
		"overlay_ip":  overlayIP,
	})
	return string(out), nil
}

// Stop shuts down the Go core cleanly.
func (b *BridgeNode) Stop() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cancel != nil {
		b.cancel()
		b.cancel = nil
	}
	if b.orch != nil {
		_ = b.orch.Close()
		b.orch = nil
	}
	if b.sig != nil {
		_ = b.sig.Close()
		b.sig = nil
	}
	if b.tunnel != nil {
		_ = b.tunnel.Close()
		b.tunnel = nil
	}
	return nil
}

type safBridgeFS struct {
	bridge StorageBridge
	mu     sync.RWMutex
	shares map[string]ports.ShareInfo
}

func (s *safBridgeFS) RegisterShare(shareID, name, rootPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shares[shareID] = ports.ShareInfo{ShareID: shareID, Name: name, Root: rootPath}
	return nil
}

func (s *safBridgeFS) RemoveShare(shareID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.shares, shareID)
	return nil
}

func (s *safBridgeFS) ListShares() []ports.ShareInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ports.ShareInfo, 0, len(s.shares))
	for _, sh := range s.shares {
		out = append(out, sh)
	}
	return out
}

func (s *safBridgeFS) ReadDir(shareID, relPath string) ([]ports.FileEntry, error) {
	raw, err := s.bridge.ListDirJSON(shareID, relPath)
	if err != nil {
		return nil, err
	}
	var entries []ports.FileEntry
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func (s *safBridgeFS) Stat(shareID, relPath string) (ports.FileEntry, error) {
	raw, err := s.bridge.StatJSON(shareID, relPath)
	if err != nil {
		return ports.FileEntry{}, err
	}
	var e ports.FileEntry
	if err := json.Unmarshal([]byte(raw), &e); err != nil {
		return ports.FileEntry{}, err
	}
	return e, nil
}

func (s *safBridgeFS) OpenRead(shareID, relPath string, offset int64) (io.ReadCloser, int64, error) {
	st, err := s.Stat(shareID, relPath)
	if err != nil {
		return nil, 0, err
	}
	return &safReader{bridge: s.bridge, shareID: shareID, relPath: relPath, offset: offset}, st.Size, nil
}

func (s *safBridgeFS) OpenWrite(shareID, relPath string, offset int64) (io.WriteCloser, error) {
	return &safWriter{bridge: s.bridge, shareID: shareID, relPath: relPath, offset: offset}, nil
}

func (s *safBridgeFS) Mkdir(shareID, relPath string) error {
	return s.bridge.Mkdir(shareID, relPath)
}

func (s *safBridgeFS) Remove(_, _ string) error {
	return fmt.Errorf("remove not supported on SAF bridge")
}

type safReader struct {
	bridge  StorageBridge
	shareID string
	relPath string
	offset  int64
	buf     bytes.Buffer
}

func (r *safReader) Read(p []byte) (int, error) {
	if r.buf.Len() == 0 {
		chunk, err := r.bridge.ReadFileChunk(r.shareID, r.relPath, r.offset, 64*1024)
		if err != nil {
			return 0, err
		}
		if len(chunk) == 0 {
			return 0, io.EOF
		}
		r.offset += int64(len(chunk))
		r.buf.Write(chunk)
	}
	return r.buf.Read(p)
}

func (r *safReader) Close() error { return nil }

type safWriter struct {
	bridge  StorageBridge
	shareID string
	relPath string
	offset  int64
}

func (w *safWriter) Write(p []byte) (int, error) {
	if err := w.bridge.WriteFileChunk(w.shareID, w.relPath, w.offset, p); err != nil {
		return 0, err
	}
	w.offset += int64(len(p))
	return len(p), nil
}

func (w *safWriter) Close() error { return nil }

