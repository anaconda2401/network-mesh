package mqtt

import (
	"crypto/ecdh"
	"fmt"
	"time"

	"network/internal/domain"
	"network/internal/ports"
)

// EnvelopeCipher implements ports.SignallingCipher using X25519 + XChaCha20-Poly1305 + ReplayGuard.
type EnvelopeCipher struct {
	localPriv *ecdh.PrivateKey
	guard     *ReplayGuard
}

// NewEnvelopeCipher creates an EnvelopeCipher bound to the local X25519 private key.
func NewEnvelopeCipher(localX25519Priv *ecdh.PrivateKey, replayWindow time.Duration) (*EnvelopeCipher, error) {
	if localX25519Priv == nil {
		return nil, fmt.Errorf("%w: nil local X25519 private key", domain.ErrInvalidInput)
	}
	return &EnvelopeCipher{
		localPriv: localX25519Priv,
		guard:     NewReplayGuard(replayWindow),
	}, nil
}

func (c *EnvelopeCipher) Seal(recipientX25519Pub []byte, topic string, plaintext []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(recipientX25519Pub)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid recipient X25519 public key: %v", domain.ErrInvalidInput, err)
	}
	return SealEnvelope(pub, topic, plaintext, time.Now())
}

func (c *EnvelopeCipher) Open(topic string, envelope []byte) ([]byte, error) {
	return OpenEnvelope(c.localPriv, topic, envelope, c.guard, time.Now())
}

func (c *EnvelopeCipher) TopicFor(namespace, peerID string) string {
	return OpaqueTopic(namespace, peerID)
}

var _ ports.SignallingCipher = (*EnvelopeCipher)(nil)

