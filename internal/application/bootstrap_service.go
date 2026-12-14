package application

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"time"

	"network/internal/domain"
	"network/internal/domain/bootstrap"
	"network/internal/domain/identity"
	"network/internal/domain/mesh"
	"network/internal/ports"
)

// BootstrapService handles ephemeral QR onboarding between an unconfigured browser
// and an authenticated mobile/desktop approver.
type BootstrapService struct {
	registry *mesh.Registry
	store    ports.AtomicStateStore
}

// NewBootstrapService creates a BootstrapService.
func NewBootstrapService(registry *mesh.Registry, store ports.AtomicStateStore) (*BootstrapService, error) {
	if registry == nil || store == nil {
		return nil, fmt.Errorf("%w: registry and store are required", domain.ErrInvalidInput)
	}
	return &BootstrapService{registry: registry, store: store}, nil
}

// ApproveBrowserQR validates a scanned QRPayload, enrolls the browser as an ephemeral peer
// with TTL, and publishes an encrypted HandoverPacket over the ephemeral bootstrap broker.
func (s *BootstrapService) ApproveBrowserQR(
	qrJSON string,
	broker ports.SignallingBroker,
	adminPriv ed25519.PrivateKey,
	privateWSSURL string,
	username string,
	password string,
	namespace string,
	stunServers []string,
	sessionTTL time.Duration,
	now time.Time,
) (mesh.TrustRecord, error) {
	var qr bootstrap.QRPayload
	if err := json.Unmarshal([]byte(qrJSON), &qr); err != nil {
		return mesh.TrustRecord{}, fmt.Errorf("%w: invalid QR JSON: %v", domain.ErrInvalidInput, err)
	}
	if err := qr.Validate(now); err != nil {
		return mesh.TrustRecord{}, err
	}

	// Deterministic ephemeral peer ID & IP from browser's X25519/WG key material.
	assignedIP := fmt.Sprintf("100.64.0.%d", (qr.BrowserWGPub[0]%200)+50)
	expiresAt := now.Add(sessionTTL).Unix()

	// For ephemeral browser peers, we derive a synthetic Ed25519 public key placeholder
	// or expect the browser's Ed25519 identity; using BrowserWGPub as peer identifier if 32 bytes.
	peerID := identity.DeviceID(ed25519.PublicKey(qr.BrowserWGPub))
	rec := mesh.TrustRecord{
		PeerID:          peerID,
		Ed25519PubKey:   append([]byte(nil), qr.BrowserWGPub...),
		X25519PubKey:    append([]byte(nil), qr.BrowserX25519Pub...),
		WireGuardPubKey: append([]byte(nil), qr.BrowserWGPub...),
		OverlayIP:       assignedIP + "/32",
		Status:          mesh.TrustActive,
		Version:         1,
		UpdatedAt:       now.Unix(),
		ExpiresAt:       expiresAt,
	}
	if existing, ok := s.registry.Get(peerID); ok {
		rec.Version = existing.Version + 1
	}
	if err := mesh.SignTrustRecord(&rec, adminPriv); err != nil {
		return mesh.TrustRecord{}, err
	}
	if err := s.registry.ApplyRecord(rec); err != nil {
		return mesh.TrustRecord{}, err
	}
	if err := s.store.SaveTrustRecords(s.registry.List()); err != nil {
		return mesh.TrustRecord{}, err
	}

	adminPub := adminPriv.Public().(ed25519.PublicKey)
	pkt := bootstrap.HandoverPacket{
		PrivateWSSURL: privateWSSURL,
		Username:      username,
		Password:      password,
		Namespace:     namespace,
		AssignedIP:    assignedIP,
		AdminPubKey:   append([]byte(nil), adminPub...),
		STUNServers:   stunServers,
		InitialPeers:  s.registry.List(),
		IssuedAt:      now.Unix(),
		ExpiresAt:     expiresAt,
	}

	sealed, err := bootstrap.SealHandover(qr.BrowserX25519Pub, qr.UUIDTopic, pkt, now)
	if err != nil {
		return mesh.TrustRecord{}, err
	}
	if err := broker.Publish(context.Background(), qr.UUIDTopic, sealed); err != nil {
		return mesh.TrustRecord{}, err
	}
	return rec, nil
}
