package identity

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"

	"network/internal/domain"
)

// KeyPair holds a device's Ed25519 signing identity and its derived X25519 key-agreement pair.
type KeyPair struct {
	Ed25519Private ed25519.PrivateKey
	Ed25519Public  ed25519.PublicKey
	X25519Private  *ecdh.PrivateKey
	X25519Public   *ecdh.PublicKey
}

// GenerateKeyPair creates a fresh Ed25519 identity keypair and derives the corresponding X25519 keys.
func GenerateKeyPair() (*KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	return FromEd25519PrivateKey(priv, pub)
}

// FromEd25519PrivateKey reconstructs a KeyPair from an existing Ed25519 private key.
func FromEd25519PrivateKey(priv ed25519.PrivateKey, pub ed25519.PublicKey) (*KeyPair, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid ed25519 private key length", domain.ErrInvalidInput)
	}
	if len(pub) == 0 {
		pub = priv.Public().(ed25519.PublicKey)
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid ed25519 public key length", domain.ErrInvalidInput)
	}

	xPriv, err := deriveX25519PrivateKey(priv.Seed())
	if err != nil {
		return nil, err
	}

	return &KeyPair{
		Ed25519Private: priv,
		Ed25519Public:  pub,
		X25519Private:  xPriv,
		X25519Public:   xPriv.PublicKey(),
	}, nil
}

// deriveX25519PrivateKey derives a clamped X25519 scalar from an Ed25519 32-byte seed (RFC 8032).
func deriveX25519PrivateKey(seed []byte) (*ecdh.PrivateKey, error) {
	h := sha512.Sum512(seed)
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64

	xPriv, err := ecdh.X25519().NewPrivateKey(h[:32])
	if err != nil {
		return nil, fmt.Errorf("derive x25519 key: %w", err)
	}
	return xPriv, nil
}

// DeviceID returns the deterministic hex-encoded SHA-256 fingerprint (first 16 bytes) of an Ed25519 public key.
func DeviceID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:16])
}

// OverlayIPv4 returns a deterministic host IPv4 address in 100.64.0.0/24 for a given Ed25519 public key.
func OverlayIPv4(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	host := (sum[16] % 254) + 1 // 1..254
	return fmt.Sprintf("100.64.0.%d", host)
}

// Role defines the administrative authority of a mesh peer.
type Role string

const (
	RoleAdmin  Role = "ADMIN"
	RoleMember Role = "MEMBER"
)

// DeviceManifest is a self-signed statement binding a device's identity, X25519, and WireGuard keys.
type DeviceManifest struct {
	DeviceID        string `json:"device_id"`
	Name            string `json:"name"`
	Role            Role   `json:"role"`
	Ed25519PubKey   []byte `json:"ed25519_pub_key"`
	X25519PubKey    []byte `json:"x25519_pub_key"`
	WireGuardPubKey []byte `json:"wireguard_pub_key"`
	Version         uint64 `json:"version"`
	IssuedAt        int64  `json:"issued_at"`
	ExpiresAt       int64  `json:"expires_at,omitempty"`
	Signature       []byte `json:"signature"`
}

// NewSignedManifest constructs and signs a DeviceManifest using the provided KeyPair.
func NewSignedManifest(kp *KeyPair, name string, wgPubKey []byte, version uint64, now time.Time) (*DeviceManifest, error) {
	if kp == nil || len(kp.Ed25519Private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: missing signing keypair", domain.ErrInvalidInput)
	}
	if len(wgPubKey) != 32 {
		return nil, fmt.Errorf("%w: wireguard public key must be 32 bytes", domain.ErrInvalidInput)
	}

	m := &DeviceManifest{
		DeviceID:        DeviceID(kp.Ed25519Public),
		Name:            name,
		Role:            RoleAdmin,
		Ed25519PubKey:   append([]byte(nil), kp.Ed25519Public...),
		X25519PubKey:    append([]byte(nil), kp.X25519Public.Bytes()...),
		WireGuardPubKey: append([]byte(nil), wgPubKey...),
		Version:         version,
		IssuedAt:        now.Unix(),
	}
	m.Signature = ed25519.Sign(kp.Ed25519Private, m.canonicalBytes())
	return m, nil
}

// Verify checks that the manifest's DeviceID matches its Ed25519PubKey and that the signature is valid.
func (m *DeviceManifest) Verify() error {
	if m == nil {
		return fmt.Errorf("%w: nil manifest", domain.ErrTamperedManifest)
	}
	if len(m.Ed25519PubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid ed25519 public key size", domain.ErrTamperedManifest)
	}
	if len(m.X25519PubKey) != 32 || len(m.WireGuardPubKey) != 32 {
		return fmt.Errorf("%w: invalid key length in manifest", domain.ErrTamperedManifest)
	}
	if m.DeviceID != DeviceID(m.Ed25519PubKey) {
		return fmt.Errorf("%w: device_id mismatch", domain.ErrTamperedManifest)
	}
	if len(m.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature length", domain.ErrInvalidSignature)
	}
	if !ed25519.Verify(ed25519.PublicKey(m.Ed25519PubKey), m.canonicalBytes(), m.Signature) {
		return fmt.Errorf("%w: manifest signature mismatch", domain.ErrInvalidSignature)
	}
	return nil
}

func (m *DeviceManifest) canonicalBytes() []byte {
	var buf bytes.Buffer
	buf.WriteString("lapis-manifest-v1")
	writeLenPrefixed(&buf, []byte(m.DeviceID))
	writeLenPrefixed(&buf, []byte(m.Name))
	writeLenPrefixed(&buf, []byte(m.Role))
	writeLenPrefixed(&buf, m.Ed25519PubKey)
	writeLenPrefixed(&buf, m.X25519PubKey)
	writeLenPrefixed(&buf, m.WireGuardPubKey)
	_ = binary.Write(&buf, binary.BigEndian, m.Version)
	_ = binary.Write(&buf, binary.BigEndian, m.IssuedAt)
	_ = binary.Write(&buf, binary.BigEndian, m.ExpiresAt)
	return buf.Bytes()
}

// IsExpired returns true if the manifest has a non-zero ExpiresAt in the past.
func (m *DeviceManifest) IsExpired(now time.Time) bool {
	return m != nil && m.ExpiresAt > 0 && now.Unix() > m.ExpiresAt
}

func writeLenPrefixed(buf *bytes.Buffer, data []byte) {
	_ = binary.Write(buf, binary.BigEndian, uint32(len(data)))
	buf.Write(data)
}

