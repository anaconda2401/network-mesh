package storage_mem

import (
	"sync"

	"network/internal/domain"
	"network/internal/domain/identity"
	"network/internal/domain/mesh"
	"network/internal/ports"
)

// MemStore implements ports.AtomicStateStore purely in RAM (used by browser WASM sessions).
type MemStore struct {
	mu      sync.RWMutex
	kp      *identity.KeyPair
	records []mesh.TrustRecord
}

func NewMemStore() *MemStore {
	return &MemStore{}
}

func (s *MemStore) SaveIdentity(kp *identity.KeyPair) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kp = kp
	return nil
}

func (s *MemStore) LoadIdentity() (*identity.KeyPair, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.kp == nil {
		return nil, domain.ErrPeerNotFound
	}
	return s.kp, nil
}

func (s *MemStore) SaveTrustRecords(records []mesh.TrustRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append([]mesh.TrustRecord(nil), records...)
	return nil
}

func (s *MemStore) LoadTrustRecords() ([]mesh.TrustRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]mesh.TrustRecord(nil), s.records...), nil
}

var _ ports.AtomicStateStore = (*MemStore)(nil)

