package mesh_test

import (
	"errors"
	"testing"
	"time"

	"network/internal/domain"
	"network/internal/domain/identity"
	"network/internal/domain/mesh"
)

func TestRegistryEnrollmentMonotonicityAndRevocation(t *testing.T) {
	adminKP, err := identity.GenerateKeyPair()
	if err != nil {
		t.Fatalf("admin keypair: %v", err)
	}
	peerKP, err := identity.GenerateKeyPair()
	if err != nil {
		t.Fatalf("peer keypair: %v", err)
	}

	reg, err := mesh.NewRegistry(adminKP.Ed25519Public)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	// Unauthorized before enrollment
	if err := reg.IsAuthorized(peerKP.Ed25519Public); !errors.Is(err, domain.ErrPeerNotFound) {
		t.Fatalf("expected ErrPeerNotFound, got %v", err)
	}

	rec := mesh.TrustRecord{
		PeerID:          identity.DeviceID(peerKP.Ed25519Public),
		Ed25519PubKey:   peerKP.Ed25519Public,
		X25519PubKey:    peerKP.X25519Public.Bytes(),
		WireGuardPubKey: make([]byte, 32),
		OverlayIP:       "10.66.0.2/32",
		Status:          mesh.TrustActive,
		Version:         2,
		UpdatedAt:       time.Now().Unix(),
	}
	if err := mesh.SignTrustRecord(&rec, adminKP.Ed25519Private); err != nil {
		t.Fatalf("SignTrustRecord: %v", err)
	}

	if err := reg.ApplyRecord(rec); err != nil {
		t.Fatalf("ApplyRecord: %v", err)
	}
	if err := reg.IsAuthorized(peerKP.Ed25519Public); err != nil {
		t.Fatalf("expected peer to be authorized, got %v", err)
	}

	// Stale version rejected
	stale := rec
	stale.Version = 2
	if err := mesh.SignTrustRecord(&stale, adminKP.Ed25519Private); err != nil {
		t.Fatalf("SignTrustRecord stale: %v", err)
	}
	if err := reg.ApplyRecord(stale); !errors.Is(err, domain.ErrStaleVersion) {
		t.Fatalf("expected ErrStaleVersion, got %v", err)
	}

	// Untrusted admin signature rejected
	rogueAdmin, _ := identity.GenerateKeyPair()
	forged := rec
	forged.Version = 3
	_ = mesh.SignTrustRecord(&forged, rogueAdmin.Ed25519Private)
	if err := reg.ApplyRecord(forged); !errors.Is(err, domain.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for rogue admin, got %v", err)
	}

	// Revocation
	if _, err := reg.RevokePeer(rec.PeerID, adminKP.Ed25519Private, time.Now()); err != nil {
		t.Fatalf("RevokePeer: %v", err)
	}
	if err := reg.IsAuthorized(peerKP.Ed25519Public); !errors.Is(err, domain.ErrPeerRevoked) {
		t.Fatalf("expected ErrPeerRevoked, got %v", err)
	}
}

func TestCoAdminEnrollmentAndRevocation(t *testing.T) {
	rootAdmin, _ := identity.GenerateKeyPair()
	coAdmin, _ := identity.GenerateKeyPair()
	thirdPeer, _ := identity.GenerateKeyPair()

	reg, _ := mesh.NewRegistry(rootAdmin.Ed25519Public)

	// Root admin enrolls coAdmin with RoleAdmin
	coRec := mesh.TrustRecord{
		PeerID:          identity.DeviceID(coAdmin.Ed25519Public),
		Name:            "phone",
		Role:            identity.RoleAdmin,
		Ed25519PubKey:   coAdmin.Ed25519Public,
		X25519PubKey:    coAdmin.X25519Public.Bytes(),
		WireGuardPubKey: make([]byte, 32),
		OverlayIP:       "100.64.0.10/32",
		Status:          mesh.TrustActive,
		Version:         1,
		UpdatedAt:       time.Now().Unix(),
	}
	_ = mesh.SignTrustRecord(&coRec, rootAdmin.Ed25519Private)
	if err := reg.ApplyRecord(coRec); err != nil {
		t.Fatalf("enroll coAdmin: %v", err)
	}

	// Co-admin signs & enrolls thirdPeer
	thirdRec := mesh.TrustRecord{
		PeerID:          identity.DeviceID(thirdPeer.Ed25519Public),
		Name:            "tablet",
		Role:            identity.RoleAdmin,
		Ed25519PubKey:   thirdPeer.Ed25519Public,
		X25519PubKey:    thirdPeer.X25519Public.Bytes(),
		WireGuardPubKey: make([]byte, 32),
		OverlayIP:       "100.64.0.11/32",
		Status:          mesh.TrustActive,
		Version:         1,
		UpdatedAt:       time.Now().Unix(),
	}
	_ = mesh.SignTrustRecord(&thirdRec, coAdmin.Ed25519Private)
	if err := reg.ApplyRecord(thirdRec); err != nil {
		t.Fatalf("coAdmin enroll thirdPeer failed: %v", err)
	}
	if err := reg.IsAuthorized(thirdPeer.Ed25519Public); err != nil {
		t.Fatalf("thirdPeer should be authorized: %v", err)
	}

	// Co-admin revokes thirdPeer
	if _, err := reg.RevokePeer(thirdRec.PeerID, coAdmin.Ed25519Private, time.Now()); err != nil {
		t.Fatalf("coAdmin revoke thirdPeer failed: %v", err)
	}
	if err := reg.IsAuthorized(thirdPeer.Ed25519Public); !errors.Is(err, domain.ErrPeerRevoked) {
		t.Fatalf("expected ErrPeerRevoked, got %v", err)
	}
}

