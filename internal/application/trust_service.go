package application

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"network/internal/domain"
	"network/internal/domain/identity"
	"network/internal/domain/mesh"
	"network/internal/ports"
)

// InvitePayload is a signed, time-bounded pairing token suitable for QR codes or copy/paste.
type InvitePayload struct {
	AdminPubKey []byte `json:"admin_pub_key"`
	BrokerURL   string `json:"broker_url"`
	Namespace   string `json:"namespace"`
	ExpiresAt   int64  `json:"expires_at"`
	Signature   []byte `json:"signature"`
}

// TrustService manages device pairing, invite token verification, and peer revocation.
type TrustService struct {
	registry *mesh.Registry
	store    ports.AtomicStateStore
}

// NewTrustService creates a TrustService backed by registry and store.
func NewTrustService(registry *mesh.Registry, store ports.AtomicStateStore) (*TrustService, error) {
	if registry == nil || store == nil {
		return nil, fmt.Errorf("%w: registry and store are required", domain.ErrInvalidInput)
	}
	return &TrustService{
		registry: registry,
		store:    store,
	}, nil
}

// CreateInviteToken creates a signed pairing token containing the admin public key and coordination endpoint.
func (s *TrustService) CreateInviteToken(adminPriv ed25519.PrivateKey, brokerURL, namespace string, ttl time.Duration, now time.Time) (string, error) {
	if len(adminPriv) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("%w: invalid admin private key", domain.ErrInvalidInput)
	}
	adminPub := adminPriv.Public().(ed25519.PublicKey)
	inv := InvitePayload{
		AdminPubKey: append([]byte(nil), adminPub...),
		BrokerURL:   brokerURL,
		Namespace:   namespace,
		ExpiresAt:   now.Add(ttl).Unix(),
	}
	unsigned, err := json.Marshal(struct {
		AdminPubKey []byte `json:"admin_pub_key"`
		BrokerURL   string `json:"broker_url"`
		Namespace   string `json:"namespace"`
		ExpiresAt   int64  `json:"expires_at"`
	}{
		AdminPubKey: inv.AdminPubKey,
		BrokerURL:   inv.BrokerURL,
		Namespace:   inv.Namespace,
		ExpiresAt:   inv.ExpiresAt,
	})
	if err != nil {
		return "", err
	}
	inv.Signature = ed25519.Sign(adminPriv, unsigned)
	raw, err := json.Marshal(inv)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// VerifyInviteToken decodes and verifies a pairing token's Ed25519 signature and expiration.
func VerifyInviteToken(token string, now time.Time) (*InvitePayload, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid invite token encoding", domain.ErrInvalidInput)
	}
	var inv InvitePayload
	if err := json.Unmarshal(raw, &inv); err != nil {
		return nil, fmt.Errorf("%w: invalid invite token payload", domain.ErrInvalidInput)
	}
	if len(inv.AdminPubKey) != ed25519.PublicKeySize || len(inv.Signature) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: invalid key or signature length", domain.ErrInvalidSignature)
	}
	if now.Unix() > inv.ExpiresAt {
		return nil, fmt.Errorf("%w: invite token expired", domain.ErrAccessDenied)
	}
	unsigned, err := json.Marshal(struct {
		AdminPubKey []byte `json:"admin_pub_key"`
		BrokerURL   string `json:"broker_url"`
		Namespace   string `json:"namespace"`
		ExpiresAt   int64  `json:"expires_at"`
	}{
		AdminPubKey: inv.AdminPubKey,
		BrokerURL:   inv.BrokerURL,
		Namespace:   inv.Namespace,
		ExpiresAt:   inv.ExpiresAt,
	})
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(ed25519.PublicKey(inv.AdminPubKey), unsigned, inv.Signature) {
		return nil, fmt.Errorf("%w: invite signature mismatch", domain.ErrInvalidSignature)
	}
	return &inv, nil
}

// EnrollPeer verifies a peer's self-signed DeviceManifest, assigns its deterministic
// 100.64.0.0/24 overlay IP, signs a TrustRecord, and persists it atomically.
func (s *TrustService) EnrollPeer(manifest *identity.DeviceManifest, adminPriv ed25519.PrivateKey, now time.Time) (mesh.TrustRecord, error) {
	if err := manifest.Verify(); err != nil {
		return mesh.TrustRecord{}, err
	}

	var nextVer uint64 = 1
	if existing, ok := s.registry.Get(manifest.DeviceID); ok {
		nextVer = existing.Version + 1
	}

	role := manifest.Role
	if role == "" {
		role = identity.RoleAdmin
	}
	overlayIP := identity.OverlayIPv4(ed25519.PublicKey(manifest.Ed25519PubKey)) + "/32"
	rec := mesh.TrustRecord{
		PeerID:          manifest.DeviceID,
		Name:            manifest.Name,
		Role:            role,
		Ed25519PubKey:   append([]byte(nil), manifest.Ed25519PubKey...),
		X25519PubKey:    append([]byte(nil), manifest.X25519PubKey...),
		WireGuardPubKey: append([]byte(nil), manifest.WireGuardPubKey...),
		OverlayIP:       overlayIP,
		Status:          mesh.TrustActive,
		Version:         nextVer,
		UpdatedAt:       now.Unix(),
	}
	if err := mesh.SignTrustRecord(&rec, adminPriv); err != nil {
		return mesh.TrustRecord{}, err
	}
	if err := s.registry.ApplyRecord(rec); err != nil {
		return mesh.TrustRecord{}, err
	}
	if err := s.store.SaveTrustRecords(s.registry.List()); err != nil {
		return mesh.TrustRecord{}, fmt.Errorf("persist trust registry: %w", err)
	}
	return rec, nil
}

// RevokePeer revokes an existing peer and persists the updated trust registry.
func (s *TrustService) RevokePeer(peerID string, adminPriv ed25519.PrivateKey, now time.Time) (mesh.TrustRecord, error) {
	rec, err := s.registry.RevokePeer(peerID, adminPriv, now)
	if err != nil {
		return mesh.TrustRecord{}, err
	}
	if err := s.store.SaveTrustRecords(s.registry.List()); err != nil {
		return mesh.TrustRecord{}, fmt.Errorf("persist trust registry: %w", err)
	}
	return rec, nil
}

