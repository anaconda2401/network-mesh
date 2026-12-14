package mqtt_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"network/internal/adapters/mock"
	"network/internal/adapters/mqtt"
	"network/internal/domain"
	"network/internal/domain/identity"
	"network/internal/ports"
)

func TestEnvelopeConfidentialityTamperAndReplay(t *testing.T) {
	senderKP, err := identity.GenerateKeyPair()
	if err != nil {
		t.Fatalf("sender keypair: %v", err)
	}
	recipientKP, err := identity.GenerateKeyPair()
	if err != nil {
		t.Fatalf("recipient keypair: %v", err)
	}
	_ = senderKP

	topic := mqtt.OpaqueTopic("mesh-alpha", identity.DeviceID(recipientKP.Ed25519Public))
	plaintext := []byte(`{"ice_ufrag":"abc","ice_pwd":"secret123"}`)
	now := time.Unix(1700000000, 0)

	env, err := mqtt.SealEnvelope(recipientKP.X25519Public, topic, plaintext, now)
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}
	if bytes.Contains(env, []byte("secret123")) {
		t.Fatalf("plaintext leaked in sealed envelope")
	}

	guard := mqtt.NewReplayGuard(2 * time.Minute)
	opened, err := mqtt.OpenEnvelope(recipientKP.X25519Private, topic, env, guard, now)
	if err != nil {
		t.Fatalf("OpenEnvelope: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("decrypted payload mismatch: got %q, want %q", opened, plaintext)
	}

	// Replay rejection (same nonce)
	if _, err := mqtt.OpenEnvelope(recipientKP.X25519Private, topic, env, guard, now); !errors.Is(err, domain.ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected on replay, got %v", err)
	}

	// Expired timestamp rejection
	if _, err := mqtt.OpenEnvelope(recipientKP.X25519Private, topic, env, guard, now.Add(5*time.Minute)); !errors.Is(err, domain.ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected on expired envelope, got %v", err)
	}

	// Tamper rejection
	tampered := append([]byte(nil), env...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := mqtt.OpenEnvelope(recipientKP.X25519Private, topic, tampered, mqtt.NewReplayGuard(2*time.Minute), now); !errors.Is(err, domain.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on tampered ciphertext, got %v", err)
	}

	// Wrong topic AAD rejection
	if _, err := mqtt.OpenEnvelope(recipientKP.X25519Private, "lapis/wrong", env, mqtt.NewReplayGuard(2*time.Minute), now); !errors.Is(err, domain.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on wrong topic AAD, got %v", err)
	}
}

func TestMockSignallingEncryptedRoundTrip(t *testing.T) {
	broker := mock.NewSignallingBroker()
	defer broker.Close()

	peerKP, _ := identity.GenerateKeyPair()
	topic := mqtt.OpaqueTopic("mesh-test", identity.DeviceID(peerKP.Ed25519Public))
	guard := mqtt.NewReplayGuard(2 * time.Minute)

	received := make(chan []byte, 1)
	ctx := context.Background()
	if err := broker.Subscribe(ctx, topic, func(_ context.Context, msg ports.SignallingMessage) {
		pt, err := mqtt.OpenEnvelope(peerKP.X25519Private, msg.Topic, msg.Payload, guard, time.Now())
		if err == nil {
			received <- pt
		}
	}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	want := []byte("hello-encrypted-signalling")
	env, err := mqtt.SealEnvelope(peerKP.X25519Public, topic, want, time.Now())
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}
	if err := broker.Publish(ctx, topic, env); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	select {
	case got := <-received:
		if !bytes.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for signalling message")
	}
}

