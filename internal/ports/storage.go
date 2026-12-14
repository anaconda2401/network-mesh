package ports

import (
	"network/internal/domain/identity"
	"network/internal/domain/mesh"
)

// AtomicStateStore persists and loads cryptographic identity and signed trust records atomically.
type AtomicStateStore interface {
	SaveIdentity(kp *identity.KeyPair) error
	LoadIdentity() (*identity.KeyPair, error)
	SaveTrustRecords(records []mesh.TrustRecord) error
	LoadTrustRecords() ([]mesh.TrustRecord, error)
}
