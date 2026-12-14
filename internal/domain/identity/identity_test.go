package identity_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"network/internal/domain"
	"network/internal/domain/identity"
)

func TestKeyPairAndX25519Derivation(t *testing.T) {
	kp, err := identity.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	reconstructed, err := identity.FromEd25519PrivateKey(kp.Ed25519Private, kp.Ed25519Public)
	if err != nil {
		t.Fatalf("FromEd25519PrivateKey failed: %v", err)
	}

	if !bytes.Equal(kp.X25519Public.Bytes(), reconstructed.X25519Public.Bytes()) {
		t.Fatalf("expected deterministic X25519 derivation")
	}

	peerKP, err := identity.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair peer failed: %v", err)
	}

	s1, err := kp.X25519Private.ECDH(peerKP.X25519Public)
	if err != nil {
		t.Fatalf("ECDH 1 failed: %v", err)
	}
	s2, err := peerKP.X25519Private.ECDH(kp.X25519Public)
	if err != nil {
		t.Fatalf("ECDH 2 failed: %v", err)
	}
	if !bytes.Equal(s1, s2) {
		t.Fatalf("ECDH shared secrets do not match")
	}
}

func TestManifestSignAndVerify(t *testing.T) {
	kp, err := identity.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	wgPub := make([]byte, 32)
	wgPub[0] = 7

	m, err := identity.NewSignedManifest(kp, "workstation", wgPub, 1, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("NewSignedManifest failed: %v", err)
	}
	if err := m.Verify(); err != nil {
		t.Fatalf("Verify failed on valid manifest: %v", err)
	}

	// Tamper with name
	tampered := *m
	tampered.Name = "evil-node"
	if err := tampered.Verify(); !errors.Is(err, domain.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on tampered name, got %v", err)
	}

	// Tamper with device ID
	tamperedID := *m
	tamperedID.DeviceID = "0000"
	if err := tamperedID.Verify(); !errors.Is(err, domain.ErrTamperedManifest) {
		t.Fatalf("expected ErrTamperedManifest on tampered device_id, got %v", err)
	}
}

