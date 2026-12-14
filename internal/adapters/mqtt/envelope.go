package mqtt

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"network/internal/domain"
)

const (
	envelopeVersion     byte = 1
	ephemeralPubSize         = 32
	nonceSize                = chacha20poly1305.NonceSizeX // 24 bytes
	timestampSize            = 8
	headerSize               = 1 + ephemeralPubSize + nonceSize + timestampSize
	defaultReplayWindow      = 2 * time.Minute
)

// OpaqueTopic derives a deterministic, privacy-preserving topic hash so the MQTT broker
// cannot observe plaintext peer IDs or mesh names.
func OpaqueTopic(namespace, peerID string) string {
	h := sha256.Sum256([]byte("lapis-topic-v1:" + namespace + ":" + peerID))
	return "lapis/" + hex.EncodeToString(h[:16])
}

// ReplayGuard tracks recently seen envelope nonces within a bounded time window.
type ReplayGuard struct {
	mu     sync.Mutex
	window time.Duration
	seen   map[[nonceSize]byte]int64
}

// NewReplayGuard creates a ReplayGuard with the specified acceptance window.
func NewReplayGuard(window time.Duration) *ReplayGuard {
	if window <= 0 {
		window = defaultReplayWindow
	}
	return &ReplayGuard{
		window: window,
		seen:   make(map[[nonceSize]byte]int64),
	}
}

// CheckAndRecord verifies the timestamp is within the allowed window and the nonce has not been seen.
func (g *ReplayGuard) CheckAndRecord(ts int64, nonce [nonceSize]byte, now time.Time) error {
	nowUnix := now.Unix()
	windowSec := int64(g.window.Seconds())
	if ts < nowUnix-windowSec || ts > nowUnix+windowSec {
		return fmt.Errorf("%w: timestamp outside replay window", domain.ErrReplayDetected)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	// Prune expired nonces to bound memory.
	cutoff := nowUnix - windowSec
	for k, seenTS := range g.seen {
		if seenTS < cutoff {
			delete(g.seen, k)
		}
	}

	if _, exists := g.seen[nonce]; exists {
		return fmt.Errorf("%w: duplicate nonce", domain.ErrReplayDetected)
	}
	g.seen[nonce] = ts
	return nil
}

// SealEnvelope encrypts plaintext for recipientX25519Pub using an ephemeral X25519 keypair,
// HKDF-SHA256, and XChaCha20-Poly1305 with topic + header bound as AAD.
func SealEnvelope(recipientX25519Pub *ecdh.PublicKey, topic string, plaintext []byte, now time.Time) ([]byte, error) {
	if recipientX25519Pub == nil {
		return nil, fmt.Errorf("%w: nil recipient X25519 public key", domain.ErrInvalidInput)
	}

	ephemPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral x25519 key: %w", err)
	}

	shared, err := ephemPriv.ECDH(recipientX25519Pub)
	if err != nil {
		return nil, fmt.Errorf("x25519 ecdh: %w", err)
	}

	symKey, err := deriveSymmetricKey(shared, ephemPriv.PublicKey().Bytes(), recipientX25519Pub.Bytes())
	if err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.NewX(symKey)
	if err != nil {
		return nil, fmt.Errorf("init xchacha20poly1305: %w", err)
	}

	var nonce [nonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, fmt.Errorf("read random nonce: %w", err)
	}

	header := make([]byte, headerSize)
	header[0] = envelopeVersion
	copy(header[1:1+ephemeralPubSize], ephemPriv.PublicKey().Bytes())
	copy(header[1+ephemeralPubSize:1+ephemeralPubSize+nonceSize], nonce[:])
	binary.BigEndian.PutUint64(header[1+ephemeralPubSize+nonceSize:], uint64(now.Unix()))

	aad := buildAAD(topic, header)
	ciphertext := aead.Seal(nil, nonce[:], plaintext, aad)

	out := make([]byte, len(header)+len(ciphertext))
	copy(out, header)
	copy(out[len(header):], ciphertext)
	return out, nil
}

// OpenEnvelope decrypts and authenticates an envelope using recipientX25519Priv and checks replay protection.
func OpenEnvelope(recipientX25519Priv *ecdh.PrivateKey, topic string, envelope []byte, guard *ReplayGuard, now time.Time) ([]byte, error) {
	if recipientX25519Priv == nil {
		return nil, fmt.Errorf("%w: nil recipient X25519 private key", domain.ErrInvalidInput)
	}
	if len(envelope) < headerSize+chacha20poly1305.Overhead {
		return nil, fmt.Errorf("%w: envelope too short", domain.ErrInvalidSignature)
	}
	if envelope[0] != envelopeVersion {
		return nil, fmt.Errorf("%w: unsupported envelope version %d", domain.ErrInvalidInput, envelope[0])
	}

	header := envelope[:headerSize]
	ephemPubBytes := header[1 : 1+ephemeralPubSize]
	var nonce [nonceSize]byte
	copy(nonce[:], header[1+ephemeralPubSize:1+ephemeralPubSize+nonceSize])
	ts := int64(binary.BigEndian.Uint64(header[1+ephemeralPubSize+nonceSize:]))

	if guard != nil {
		if err := guard.CheckAndRecord(ts, nonce, now); err != nil {
			return nil, err
		}
	}

	ephemPub, err := ecdh.X25519().NewPublicKey(ephemPubBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ephemeral public key", domain.ErrInvalidSignature)
	}

	shared, err := recipientX25519Priv.ECDH(ephemPub)
	if err != nil {
		return nil, fmt.Errorf("%w: ecdh failed", domain.ErrInvalidSignature)
	}

	symKey, err := deriveSymmetricKey(shared, ephemPubBytes, recipientX25519Priv.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.NewX(symKey)
	if err != nil {
		return nil, fmt.Errorf("init xchacha20poly1305: %w", err)
	}

	aad := buildAAD(topic, header)
	plaintext, err := aead.Open(nil, nonce[:], envelope[headerSize:], aad)
	if err != nil {
		return nil, fmt.Errorf("%w: envelope authentication failed", domain.ErrInvalidSignature)
	}
	return plaintext, nil
}

func deriveSymmetricKey(shared, ephemPub, recipientPub []byte) ([]byte, error) {
	salt := make([]byte, 0, len(ephemPub)+len(recipientPub))
	salt = append(salt, ephemPub...)
	salt = append(salt, recipientPub...)
	r := hkdf.New(sha256.New, shared, salt, []byte("lapis-signalling-xchacha20poly1305-v1"))
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, fmt.Errorf("hkdf derive key: %w", err)
	}
	return key, nil
}

func buildAAD(topic string, header []byte) []byte {
	aad := make([]byte, 0, len(topic)+1+len(header))
	aad = append(aad, []byte(topic)...)
	aad = append(aad, 0)
	aad = append(aad, header...)
	return aad
}

