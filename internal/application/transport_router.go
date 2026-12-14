package application

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sync"

	"network/internal/domain"
	"network/internal/ports"
)

// TransportTier identifies the active transport layer for a peer.
type TransportTier string

const (
	TierWebRTC    TransportTier = "webrtc"
	TierWireGuard TransportTier = "wireguard"
	TierMQTT      TransportTier = "mqtt"
)

// TransportRouter implements automatic Chain-of-Responsibility failover:
// Tier 1 (WebRTC) -> Tier 2 (WireGuard netstack) -> Tier 3 (MQTT control plane).
type TransportRouter struct {
	webrtcClient    ports.RemoteShareClient
	wireguardClient ports.RemoteShareClient
	mqttControl     ports.SignallingBroker

	mu         sync.RWMutex
	activeTier map[string]TransportTier
}

// NewTransportRouter creates a TransportRouter with Tier 1 (WebRTC), Tier 2 (WireGuard), and Tier 3 (MQTT).
func NewTransportRouter(
	webrtcClient ports.RemoteShareClient,
	wireguardClient ports.RemoteShareClient,
	mqttControl ports.SignallingBroker,
) (*TransportRouter, error) {
	if wireguardClient == nil {
		return nil, fmt.Errorf("%w: wireguard fallback client is required", domain.ErrInvalidInput)
	}
	return &TransportRouter{
		webrtcClient:    webrtcClient,
		wireguardClient: wireguardClient,
		mqttControl:     mqttControl,
		activeTier:      make(map[string]TransportTier),
	}, nil
}

// ActiveTier returns the currently selected transport tier for peerAddr.
func (r *TransportRouter) ActiveTier(peerAddr string) TransportTier {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if t, ok := r.activeTier[peerAddr]; ok {
		return t
	}
	if r.webrtcClient != nil {
		return TierWebRTC
	}
	return TierWireGuard
}

func (r *TransportRouter) setTier(peerAddr string, tier TransportTier) {
	r.mu.Lock()
	r.activeTier[peerAddr] = tier
	r.mu.Unlock()
}

func (r *TransportRouter) ListShares(ctx context.Context, peerAddr string) ([]ports.ShareInfo, error) {
	if r.webrtcClient != nil {
		if shares, err := r.webrtcClient.ListShares(ctx, peerAddr); err == nil {
			r.setTier(peerAddr, TierWebRTC)
			return shares, nil
		}
	}
	r.setTier(peerAddr, TierWireGuard)
	return r.wireguardClient.ListShares(ctx, peerAddr)
}

func (r *TransportRouter) ReadDir(ctx context.Context, peerAddr, shareID, relPath string) ([]ports.FileEntry, error) {
	if r.webrtcClient != nil {
		if entries, err := r.webrtcClient.ReadDir(ctx, peerAddr, shareID, relPath); err == nil {
			r.setTier(peerAddr, TierWebRTC)
			return entries, nil
		}
	}
	r.setTier(peerAddr, TierWireGuard)
	return r.wireguardClient.ReadDir(ctx, peerAddr, shareID, relPath)
}

// Download attempts Tier 1 (WebRTC) and seamlessly fails over mid-transfer to Tier 2 (WireGuard netstack)
// resuming from offset + bytesAlreadyWritten.
func (r *TransportRouter) Download(ctx context.Context, peerAddr, shareID, relPath string, offset int64, dst io.Writer) (int64, string, error) {
	hasher := sha256.New()
	cw := &countingHashWriter{dst: dst, hasher: hasher}

	if r.webrtcClient != nil {
		n, digest, err := r.webrtcClient.Download(ctx, peerAddr, shareID, relPath, offset, cw)
		if err == nil {
			r.setTier(peerAddr, TierWebRTC)
			return n, digest, nil
		}
		// Tier 1 failed (either before or mid-transfer): fail over to WireGuard netstack from exact byte offset.
		r.setTier(peerAddr, TierWireGuard)
		resumedOffset := offset + cw.written
		n2, _, err2 := r.wireguardClient.Download(ctx, peerAddr, shareID, relPath, resumedOffset, cw)
		if err2 != nil {
			return cw.written, "", err2
		}
		_ = n2
		return cw.written, hex.EncodeToString(hasher.Sum(nil)), nil
	}

	r.setTier(peerAddr, TierWireGuard)
	return r.wireguardClient.Download(ctx, peerAddr, shareID, relPath, offset, dst)
}

func (r *TransportRouter) Upload(ctx context.Context, peerAddr, shareID, relPath string, src io.Reader) (string, error) {
	if r.webrtcClient != nil {
		if digest, err := r.webrtcClient.Upload(ctx, peerAddr, shareID, relPath, src); err == nil {
			r.setTier(peerAddr, TierWebRTC)
			return digest, nil
		}
	}
	r.setTier(peerAddr, TierWireGuard)
	return r.wireguardClient.Upload(ctx, peerAddr, shareID, relPath, src)
}

type countingHashWriter struct {
	dst     io.Writer
	hasher  io.Writer
	written int64
}

func (c *countingHashWriter) Write(p []byte) (int, error) {
	n, err := c.dst.Write(p)
	if n > 0 {
		_, _ = c.hasher.Write(p[:n])
		c.written += int64(n)
	}
	return n, err
}

var _ ports.RemoteShareClient = (*TransportRouter)(nil)

