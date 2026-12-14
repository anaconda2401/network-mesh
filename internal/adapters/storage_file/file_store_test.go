package storage_file_test

import (
	"bytes"
	"testing"
	"time"

	"network/internal/adapters/storage_file"
	"network/internal/domain/identity"
	"network/internal/domain/mesh"
)

func TestFileStoreIdentityAndTrustRoundTrip(t *testing.T) {
	dir := t.TempDir()
	store, err := storage_file.NewFileStore(dir)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	kp, err := identity.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if err := store.SaveIdentity(kp); err != nil {
		t.Fatalf("SaveIdentity: %v", err)
	}

	loaded, err := store.LoadIdentity()
	if err != nil {
		t.Fatalf("LoadIdentity: %v", err)
	}
	if !bytes.Equal(kp.Ed25519Public, loaded.Ed25519Public) {
		t.Fatalf("loaded public key mismatch")
	}

	rec := mesh.TrustRecord{
		PeerID:          identity.DeviceID(kp.Ed25519Public),
		Ed25519PubKey:   kp.Ed25519Public,
		X25519PubKey:    kp.X25519Public.Bytes(),
		WireGuardPubKey: make([]byte, 32),
		OverlayIP:       identity.OverlayIPv4(kp.Ed25519Public) + "/32",
		Status:          mesh.TrustActive,
		Version:         1,
		UpdatedAt:       time.Now().Unix(),
	}
	if err := mesh.SignTrustRecord(&rec, kp.Ed25519Private); err != nil {
		t.Fatalf("SignTrustRecord: %v", err)
	}
	if err := store.SaveTrustRecords([]mesh.TrustRecord{rec}); err != nil {
		t.Fatalf("SaveTrustRecords: %v", err)
	}

	recs, err := store.LoadTrustRecords()
	if err != nil {
		t.Fatalf("LoadTrustRecords: %v", err)
	}
	if len(recs) != 1 || recs[0].PeerID != rec.PeerID {
		t.Fatalf("unexpected loaded trust records: %+v", recs)
	}
}

