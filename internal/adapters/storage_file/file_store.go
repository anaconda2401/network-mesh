//go:build !js

package storage_file

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"network/internal/domain"
	"network/internal/domain/identity"
	"network/internal/domain/mesh"
	"network/internal/ports"
)

type persistedIdentity struct {
	Ed25519Private []byte `json:"ed25519_private"`
}

// FileStore implements ports.AtomicStateStore with temp-file + fsync + 0600 + rename.
type FileStore struct {
	dir string
}

// NewFileStore creates a FileStore rooted at dir, ensuring 0700 directory permissions.
func NewFileStore(dir string) (*FileStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("%w: storage directory cannot be empty", domain.ErrInvalidInput)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create storage dir: %w", err)
	}
	return &FileStore{dir: dir}, nil
}

func (s *FileStore) SaveIdentity(kp *identity.KeyPair) error {
	if kp == nil || len(kp.Ed25519Private) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: invalid keypair", domain.ErrInvalidInput)
	}
	payload := persistedIdentity{
		Ed25519Private: append([]byte(nil), kp.Ed25519Private...),
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal identity: %w", err)
	}
	return writeAtomic(filepath.Join(s.dir, "identity.json"), data)
}

func (s *FileStore) LoadIdentity() (*identity.KeyPair, error) {
	data, err := os.ReadFile(filepath.Join(s.dir, "identity.json"))
	if err != nil {
		return nil, fmt.Errorf("read identity: %w", err)
	}
	var payload persistedIdentity
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("unmarshal identity: %w", err)
	}
	return identity.FromEd25519PrivateKey(ed25519.PrivateKey(payload.Ed25519Private), nil)
}

func (s *FileStore) SaveTrustRecords(records []mesh.TrustRecord) error {
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal trust records: %w", err)
	}
	return writeAtomic(filepath.Join(s.dir, "trust_registry.json"), data)
}

func (s *FileStore) LoadTrustRecords() ([]mesh.TrustRecord, error) {
	path := filepath.Join(s.dir, "trust_registry.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read trust records: %w", err)
	}
	var records []mesh.TrustRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, fmt.Errorf("unmarshal trust records: %w", err)
	}
	return records, nil
}

func writeAtomic(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".network-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return fmt.Errorf("atomic rename: %w", err)
	}
	cleanup = false
	return nil
}

var _ ports.AtomicStateStore = (*FileStore)(nil)

