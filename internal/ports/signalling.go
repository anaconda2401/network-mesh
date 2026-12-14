package ports

import (
	"context"
	"time"
)

// SignallingConfig holds vendor-agnostic broker connection settings injected at runtime.
type SignallingConfig struct {
	BrokerURL       string
	ClientID        string
	Username        string
	Password        string
	TopicPrefix     string
	KeepAlive       time.Duration
	ConnectTimeout  time.Duration
	MaxReconnectInt time.Duration
}

// SignallingMessage represents a decoded signalling payload received from a broker.
type SignallingMessage struct {
	Topic   string
	Payload []byte
}

// SignallingHandler processes an incoming signalling message.
type SignallingHandler func(ctx context.Context, msg SignallingMessage)

// SignallingBroker abstracts pub/sub signalling over an untrusted broker.
type SignallingBroker interface {
	Publish(ctx context.Context, topic string, payload []byte) error
	Subscribe(ctx context.Context, topic string, handler SignallingHandler) error
	Close() error
}

// SignallingCipher seals and opens per-pair authenticated-encrypted signalling envelopes.
type SignallingCipher interface {
	Seal(recipientX25519Pub []byte, topic string, plaintext []byte) ([]byte, error)
	Open(topic string, envelope []byte) ([]byte, error)
	TopicFor(namespace, peerID string) string
}
