//go:build js && wasm

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sync"
	"syscall/js"
	"time"

	"network/internal/adapters/mqtt"
	"network/internal/adapters/storage_mem"
	"network/internal/adapters/webdav_http"
	"network/internal/adapters/webrtc_dc"
	"network/internal/adapters/wireguard"
	"network/internal/application"
	"network/internal/domain/bootstrap"
	"network/internal/domain/identity"
	"network/internal/domain/mesh"
	"network/internal/ports"
)

type wasmNode struct {
	mu        sync.Mutex
	ctx       context.Context
	cancel    context.CancelFunc
	localID   string
	overlayIP string
	xPriv     *ecdh.PrivateKey
	wgPriv    *ecdh.PrivateKey
	registry  *mesh.Registry
	tunnel    *wireguard.Tunnel
	orch      *application.MeshOrchestrator
	sig       ports.SignallingBroker
	client    *webdav_http.Client
	bootSig   ports.SignallingBroker
}

func main() {
	node := &wasmNode{}

	js.Global().Set("networkWasmGenerateQR", js.FuncOf(func(_ js.Value, args []js.Value) any {
		bootstrapURL := ""
		if len(args) > 0 {
			bootstrapURL = args[0].String()
		}
		return makePromise(func() (any, error) {
			return node.startBootstrapQR(bootstrapURL)
		})
	}))

	js.Global().Set("networkWasmConnectPeer", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return makePromise(func() (any, error) { return nil, fmt.Errorf("peer_id required") })
		}
		peerID := args[0].String()
		return makePromise(func() (any, error) {
			return nil, node.connectPeer(peerID)
		})
	}))

	js.Global().Set("networkWasmBrowse", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 3 {
			return makePromise(func() (any, error) { return nil, fmt.Errorf("peerAddr, shareId, path required") })
		}
		return makePromise(func() (any, error) {
			return node.browse(args[0].String(), args[1].String(), args[2].String())
		})
	}))

	js.Global().Set("networkWasmDownload", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 3 {
			return makePromise(func() (any, error) { return nil, fmt.Errorf("peerAddr, shareId, path required") })
		}
		return makePromise(func() (any, error) {
			return node.download(args[0].String(), args[1].String(), args[2].String())
		})
	}))

	js.Global().Set("networkWasmStatus", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		return node.statusJSON()
	}))

	js.Global().Set("networkWasmStop", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		node.stop()
		return nil
	}))

	select {}
}

func (n *wasmNode) startBootstrapQR(bootstrapWSSURL string) (string, error) {
	if bootstrapWSSURL == "" {
		return "", fmt.Errorf("bootstrap_wss_url is required")
	}
	n.stop()

	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	wgPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	topic := "net-boot/" + hex.EncodeToString(rnd[:])

	ctx, cancel := context.WithCancel(context.Background())
	bootSig, err := mqtt.NewClient(ctx, ports.SignallingConfig{
		BrokerURL: bootstrapWSSURL,
		ClientID:  "wasm-boot-" + hex.EncodeToString(rnd[:4]),
	})
	if err != nil {
		cancel()
		return "", err
	}

	n.mu.Lock()
	n.ctx = ctx
	n.cancel = cancel
	n.xPriv = xPriv
	n.wgPriv = wgPriv
	n.bootSig = bootSig
	n.mu.Unlock()

	if err := bootSig.Subscribe(ctx, topic, func(cbCtx context.Context, msg ports.SignallingMessage) {
		pkt, err := bootstrap.OpenHandover(xPriv, topic, msg.Payload, time.Now())
		if err != nil {
			return
		}
		_ = n.applyHandover(cbCtx, pkt)
	}); err != nil {
		n.stop()
		return "", err
	}

	qr := bootstrap.QRPayload{
		BootstrapWSSURL:  bootstrapWSSURL,
		UUIDTopic:        topic,
		BrowserX25519Pub: xPriv.PublicKey().Bytes(),
		BrowserWGPub:     wgPriv.PublicKey().Bytes(),
		ExpiresAt:        time.Now().Add(5 * time.Minute).Unix(),
	}
	raw, _ := json.Marshal(qr)
	return string(raw), nil
}

func (n *wasmNode) applyHandover(ctx context.Context, pkt *bootstrap.HandoverPacket) error {
	addr, err := netip.ParseAddr(pkt.AssignedIP)
	if err != nil {
		return err
	}
	reg, err := mesh.NewRegistry(ed25519.PublicKey(pkt.AdminPubKey))
	if err != nil {
		return err
	}
	for _, r := range pkt.InitialPeers {
		_ = reg.ApplyRecord(r)
	}
	_ = storage_mem.NewMemStore().SaveTrustRecords(reg.List())

	tun, err := wireguard.NewTunnel(wireguard.TunnelConfig{
		PrivateKey:   n.wgPriv.Bytes(),
		LocalAddress: addr,
		MTU:          1280,
	})
	if err != nil {
		return err
	}

	localID := identity.DeviceID(ed25519.PublicKey(n.wgPriv.PublicKey().Bytes()))
	sig, err := mqtt.NewClient(ctx, ports.SignallingConfig{
		BrokerURL: pkt.PrivateWSSURL,
		ClientID:  "wasm-" + localID[:8],
		Username:  pkt.Username,
		Password:  pkt.Password,
	})
	if err != nil {
		_ = tun.Close()
		return err
	}

	cipher, err := mqtt.NewEnvelopeCipher(n.xPriv, 2*time.Minute)
	if err != nil {
		_ = sig.Close()
		_ = tun.Close()
		return err
	}

	dcFactory := func() (ports.PacketTransportAgent, error) {
		return webrtc_dc.NewAgent(webrtc_dc.Config{STUNServers: pkt.STUNServers})
	}
	orch, err := application.NewMeshOrchestrator(localID, pkt.Namespace, reg, sig, cipher, tun, dcFactory)
	if err != nil {
		_ = sig.Close()
		_ = tun.Close()
		return err
	}
	if err := orch.Start(ctx); err != nil {
		_ = orch.Close()
		_ = sig.Close()
		_ = tun.Close()
		return err
	}

	n.mu.Lock()
	n.localID = localID
	n.overlayIP = pkt.AssignedIP
	n.registry = reg
	n.tunnel = tun
	n.sig = sig
	n.orch = orch
	n.client = webdav_http.NewClient(tun.DialContext)
	n.mu.Unlock()
	return nil
}

func (n *wasmNode) connectPeer(peerID string) error {
	n.mu.Lock()
	orch := n.orch
	ctx := n.ctx
	n.mu.Unlock()
	if orch == nil {
		return fmt.Errorf("wasm node not bootstrapped")
	}
	cCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	return orch.ConnectPeer(cCtx, peerID)
}

func (n *wasmNode) browse(peerAddr, shareID, relPath string) (string, error) {
	n.mu.Lock()
	cli := n.client
	ctx := n.ctx
	n.mu.Unlock()
	if cli == nil {
		return "", fmt.Errorf("wasm node not ready")
	}
	if shareID == "" {
		sh, err := cli.ListShares(ctx, peerAddr)
		if err != nil {
			return "", err
		}
		b, _ := json.Marshal(sh)
		return string(b), nil
	}
	entries, err := cli.ReadDir(ctx, peerAddr, shareID, relPath)
	if err != nil {
		return "", err
	}
	b, _ := json.Marshal(entries)
	return string(b), nil
}

func (n *wasmNode) download(peerAddr, shareID, relPath string) (any, error) {
	n.mu.Lock()
	cli := n.client
	ctx := n.ctx
	n.mu.Unlock()
	if cli == nil {
		return nil, fmt.Errorf("wasm node not ready")
	}
	var buf bytes.Buffer
	if _, _, err := cli.Download(ctx, peerAddr, shareID, relPath, 0, &buf); err != nil {
		return nil, err
	}
	data := buf.Bytes()
	u8 := js.Global().Get("Uint8Array").New(len(data))
	js.CopyBytesToJS(u8, data)
	return u8, nil
}

func (n *wasmNode) statusJSON() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	sessions := []application.PeerStatus{}
	if n.orch != nil {
		sessions = n.orch.Status()
	}
	b, _ := json.Marshal(map[string]any{
		"local_id":   n.localID,
		"overlay_ip": n.overlayIP,
		"sessions":   sessions,
	})
	return string(b)
}

func (n *wasmNode) stop() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cancel != nil {
		n.cancel()
		n.cancel = nil
	}
	if n.orch != nil {
		_ = n.orch.Close()
		n.orch = nil
	}
	if n.sig != nil {
		_ = n.sig.Close()
		n.sig = nil
	}
	if n.bootSig != nil {
		_ = n.bootSig.Close()
		n.bootSig = nil
	}
	if n.tunnel != nil {
		_ = n.tunnel.Close()
		n.tunnel = nil
	}
}

func makePromise(fn func() (any, error)) js.Value {
	handler := js.FuncOf(func(_ js.Value, args []js.Value) any {
		resolve := args[0]
		reject := args[1]
		go func() {
			res, err := fn()
			if err != nil {
				reject.Invoke(js.Global().Get("Error").New(err.Error()))
				return
			}
			resolve.Invoke(res)
		}()
		return nil
	})
	return js.Global().Get("Promise").New(handler)
}

