package mesh

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"sync"
	"time"

	"network/internal/domain"
	"network/internal/domain/identity"
)

// TrustStatus represents the authorization state of a peer in the mesh.
type TrustStatus string

const (
	TrustPending TrustStatus = "PENDING"
	TrustActive  TrustStatus = "ACTIVE"
	TrustRevoked TrustStatus = "REVOKED"
)

// TrustRecord is a co-admin-signed authorization or revocation entry for a mesh peer.
type TrustRecord struct {
	PeerID          string        `json:"peer_id"`
	Name            string        `json:"name,omitempty"`
	Role            identity.Role `json:"role,omitempty"`
	Ed25519PubKey   []byte        `json:"ed25519_pub_key"`
	X25519PubKey    []byte        `json:"x25519_pub_key"`
	WireGuardPubKey []byte        `json:"wireguard_pub_key"`
	OverlayIP       string        `json:"overlay_ip"`
	Status          TrustStatus   `json:"status"`
	Version         uint64        `json:"version"`
	UpdatedAt       int64         `json:"updated_at"`
	ExpiresAt       int64         `json:"expires_at,omitempty"`
	AdminPubKey     []byte        `json:"admin_pub_key"`
	AdminSignature  []byte        `json:"admin_signature"`
}

// SignTrustRecord signs a TrustRecord with the mesh administrator's Ed25519 private key.
func SignTrustRecord(rec *TrustRecord, adminPriv ed25519.PrivateKey) error {
	if rec == nil {
		return fmt.Errorf("%w: nil trust record", domain.ErrInvalidInput)
	}
	if len(adminPriv) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: invalid admin private key", domain.ErrInvalidInput)
	}
	if len(rec.Ed25519PubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid peer ed25519 public key", domain.ErrInvalidInput)
	}
	if rec.PeerID == "" {
		rec.PeerID = identity.DeviceID(rec.Ed25519PubKey)
	}
	adminPub := adminPriv.Public().(ed25519.PublicKey)
	rec.AdminPubKey = append([]byte(nil), adminPub...)
	rec.AdminSignature = ed25519.Sign(adminPriv, rec.canonicalBytes())
	return nil
}

// VerifyTrustRecord validates the admin signature and structural integrity of a TrustRecord.
func VerifyTrustRecord(rec *TrustRecord, expectedAdminPub ed25519.PublicKey) error {
	if rec == nil {
		return fmt.Errorf("%w: nil trust record", domain.ErrInvalidSignature)
	}
	if len(expectedAdminPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid expected admin public key", domain.ErrInvalidInput)
	}
	if !bytes.Equal(rec.AdminPubKey, expectedAdminPub) {
		return fmt.Errorf("%w: untrusted admin public key", domain.ErrInvalidSignature)
	}
	if len(rec.Ed25519PubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid peer ed25519 public key", domain.ErrInvalidInput)
	}
	if rec.PeerID != identity.DeviceID(rec.Ed25519PubKey) {
		return fmt.Errorf("%w: peer_id does not match ed25519_pub_key", domain.ErrTamperedManifest)
	}
	if len(rec.AdminSignature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature length", domain.ErrInvalidSignature)
	}
	if !ed25519.Verify(expectedAdminPub, rec.canonicalBytes(), rec.AdminSignature) {
		return fmt.Errorf("%w: admin signature verification failed", domain.ErrInvalidSignature)
	}
	return nil
}

func (r *TrustRecord) canonicalBytes() []byte {
	var buf bytes.Buffer
	buf.WriteString("lapis-trust-v1")
	writeLenPrefixed(&buf, []byte(r.PeerID))
	writeLenPrefixed(&buf, []byte(r.Name))
	writeLenPrefixed(&buf, []byte(r.Role))
	writeLenPrefixed(&buf, r.Ed25519PubKey)
	writeLenPrefixed(&buf, r.X25519PubKey)
	writeLenPrefixed(&buf, r.WireGuardPubKey)
	writeLenPrefixed(&buf, []byte(r.OverlayIP))
	writeLenPrefixed(&buf, []byte(r.Status))
	_ = binary.Write(&buf, binary.BigEndian, r.Version)
	_ = binary.Write(&buf, binary.BigEndian, r.UpdatedAt)
	_ = binary.Write(&buf, binary.BigEndian, r.ExpiresAt)
	writeLenPrefixed(&buf, r.AdminPubKey)
	return buf.Bytes()
}

func writeLenPrefixed(buf *bytes.Buffer, data []byte) {
	_ = binary.Write(buf, binary.BigEndian, uint32(len(data)))
	buf.Write(data)
}

// Registry maintains the monotonic trust state of peers authorized by a specific mesh admin.
type Registry struct {
	mu          sync.RWMutex
	adminPubKey ed25519.PublicKey
	records     map[string]TrustRecord
}

// NewRegistry creates a TrustRegistry anchored to the given admin Ed25519 public key.
func NewRegistry(adminPubKey ed25519.PublicKey) (*Registry, error) {
	if len(adminPubKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid admin public key", domain.ErrInvalidInput)
	}
	return &Registry{
		adminPubKey: append([]byte(nil), adminPubKey...),
		records:     make(map[string]TrustRecord),
	}, nil
}

// isTrustedAdmin checks whether signerPub is the root admin OR an active co-admin in the registry.
func (r *Registry) isTrustedAdmin(signerPub ed25519.PublicKey) bool {
	if bytes.Equal(signerPub, r.adminPubKey) {
		return true
	}
	signerID := identity.DeviceID(signerPub)
	rec, ok := r.records[signerID]
	if !ok || rec.Status != TrustActive {
		return false
	}
	if rec.Role != identity.RoleAdmin {
		return false
	}
	if rec.ExpiresAt > 0 && time.Now().Unix() > rec.ExpiresAt {
		return false
	}
	return true
}

// ApplyRecord verifies and applies a TrustRecord signed by the root admin or any active co-admin,
// provided its monotonic Version is strictly newer.
func (r *Registry) ApplyRecord(rec TrustRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(rec.AdminPubKey) != ed25519.PublicKeySize || !r.isTrustedAdmin(ed25519.PublicKey(rec.AdminPubKey)) {
		return fmt.Errorf("%w: untrusted signer public key", domain.ErrInvalidSignature)
	}
	if err := VerifyTrustRecord(&rec, ed25519.PublicKey(rec.AdminPubKey)); err != nil {
		return err
	}

	if existing, ok := r.records[rec.PeerID]; ok {
		if rec.Version <= existing.Version {
			return fmt.Errorf("%w: got version %d, current %d", domain.ErrStaleVersion, rec.Version, existing.Version)
		}
	}
	r.records[rec.PeerID] = cloneRecord(rec)
	return nil
}

// RevokePeer creates and applies a signed revocation record with an incremented Version.
func (r *Registry) RevokePeer(peerID string, adminPriv ed25519.PrivateKey, now time.Time) (TrustRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	existing, ok := r.records[peerID]
	if !ok {
		return TrustRecord{}, fmt.Errorf("%w: %s", domain.ErrPeerNotFound, peerID)
	}
	signerPub := adminPriv.Public().(ed25519.PublicKey)
	if !r.isTrustedAdmin(signerPub) {
		return TrustRecord{}, fmt.Errorf("%w: signer is not an active co-admin", domain.ErrUnauthorized)
	}

	revoked := cloneRecord(existing)
	revoked.Status = TrustRevoked
	revoked.Version = existing.Version + 1
	revoked.UpdatedAt = now.Unix()

	if err := SignTrustRecord(&revoked, adminPriv); err != nil {
		return TrustRecord{}, err
	}
	if err := VerifyTrustRecord(&revoked, signerPub); err != nil {
		return TrustRecord{}, err
	}

	r.records[peerID] = cloneRecord(revoked)
	return revoked, nil
}

// IsAuthorized verifies whether a peer's Ed25519 public key is currently active, not revoked, and not expired.
func (r *Registry) IsAuthorized(peerPubKey []byte) error {
	return r.IsAuthorizedAt(peerPubKey, time.Now())
}

// IsAuthorizedAt verifies authorization against a deterministic timestamp.
func (r *Registry) IsAuthorizedAt(peerPubKey []byte, now time.Time) error {
	if len(peerPubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid peer public key", domain.ErrUnauthorized)
	}
	peerID := identity.DeviceID(ed25519.PublicKey(peerPubKey))

	r.mu.RLock()
	defer r.mu.RUnlock()

	rec, ok := r.records[peerID]
	if !ok {
		return fmt.Errorf("%w: %s", domain.ErrPeerNotFound, peerID)
	}
	if err := VerifyTrustRecord(&rec, ed25519.PublicKey(rec.AdminPubKey)); err != nil {
		return err
	}
	if rec.Status == TrustRevoked {
		return fmt.Errorf("%w: %s", domain.ErrPeerRevoked, peerID)
	}
	if rec.Status != TrustActive {
		return fmt.Errorf("%w: status %s", domain.ErrUnauthorized, rec.Status)
	}
	if rec.ExpiresAt > 0 && now.Unix() > rec.ExpiresAt {
		return fmt.Errorf("%w: ephemeral grant expired for %s", domain.ErrAccessDenied, peerID)
	}
	return nil
}

// Get returns a copy of the TrustRecord for the given peerID.
func (r *Registry) Get(peerID string) (TrustRecord, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.records[peerID]
	if !ok {
		return TrustRecord{}, false
	}
	return cloneRecord(rec), true
}

// List returns a snapshot of all TrustRecords in the registry.
func (r *Registry) List() []TrustRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]TrustRecord, 0, len(r.records))
	for _, rec := range r.records {
		out = append(out, cloneRecord(rec))
	}
	return out
}

func cloneRecord(rec TrustRecord) TrustRecord {
	c := rec
	c.Ed25519PubKey = append([]byte(nil), rec.Ed25519PubKey...)
	c.X25519PubKey = append([]byte(nil), rec.X25519PubKey...)
	c.WireGuardPubKey = append([]byte(nil), rec.WireGuardPubKey...)
	c.AdminPubKey = append([]byte(nil), rec.AdminPubKey...)
	c.AdminSignature = append([]byte(nil), rec.AdminSignature...)
	return c
}

