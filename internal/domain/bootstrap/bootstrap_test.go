package bootstrap_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"network/internal/domain"
	"network/internal/domain/bootstrap"
)

func TestQRHandoverSealOpenAndExpiry(t *testing.T) {
	browserPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	wgPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	now := time.Unix(1700000000, 0)

	qr := bootstrap.QRPayload{
		BootstrapWSSURL:  "wss://broker.example.invalid:8884/mqtt",
		UUIDTopic:        "bootstrap/uuid-1234",
		BrowserX25519Pub: browserPriv.PublicKey().Bytes(),
		BrowserWGPub:     wgPriv.PublicKey().Bytes(),
		ExpiresAt:        now.Add(2 * time.Minute).Unix(),
	}
	if err := qr.Validate(now); err != nil {
		t.Fatalf("QR Validate: %v", err)
	}

	pkt := bootstrap.HandoverPacket{
		PrivateWSSURL: "wss://private.example.invalid:8884/mqtt",
		Namespace:     "mesh-1",
		AssignedIP:    "100.64.0.42",
		IssuedAt:      now.Unix(),
		ExpiresAt:     now.Add(1 * time.Hour).Unix(),
	}

	sealed, err := bootstrap.SealHandover(qr.BrowserX25519Pub, qr.UUIDTopic, pkt, now)
	if err != nil {
		t.Fatalf("SealHandover: %v", err)
	}

	opened, err := bootstrap.OpenHandover(browserPriv, qr.UUIDTopic, sealed, now)
	if err != nil {
		t.Fatalf("OpenHandover: %v", err)
	}
	if opened.AssignedIP != "100.64.0.42" || opened.PrivateWSSURL != pkt.PrivateWSSURL {
		t.Fatalf("unexpected handover packet: %+v", opened)
	}

	// Expired handover rejected
	if _, err := bootstrap.OpenHandover(browserPriv, qr.UUIDTopic, sealed, now.Add(2*time.Hour)); !errors.Is(err, domain.ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied on expired handover, got %v", err)
	}
}

