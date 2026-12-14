package application

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	"network/internal/domain"
	"network/internal/ports"
)

// TransferResult summarizes a completed cross-peer file copy operation.
type TransferResult struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// TransferService coordinates shared-folder browsing and cross-peer copy/paste.
type TransferService struct {
	localFS ports.SandboxedFS
	remote  ports.RemoteShareClient
}

// NewTransferService constructs a TransferService.
func NewTransferService(localFS ports.SandboxedFS, remote ports.RemoteShareClient) (*TransferService, error) {
	if localFS == nil || remote == nil {
		return nil, fmt.Errorf("%w: localFS and remote client are required", domain.ErrInvalidInput)
	}
	return &TransferService{
		localFS: localFS,
		remote:  remote,
	}, nil
}

func (s *TransferService) ListRemoteShares(ctx context.Context, peerAddr string) ([]ports.ShareInfo, error) {
	return s.remote.ListShares(ctx, peerAddr)
}

func (s *TransferService) BrowseRemote(ctx context.Context, peerAddr, shareID, relPath string) ([]ports.FileEntry, error) {
	return s.remote.ReadDir(ctx, peerAddr, shareID, relPath)
}

// CopyRemoteToLocal downloads a file from a remote peer's share into a local share with SHA-256 verification.
func (s *TransferService) CopyRemoteToLocal(ctx context.Context, peerAddr, remoteShare, remotePath, localShare, localPath string, offset int64) (TransferResult, error) {
	wc, err := s.localFS.OpenWrite(localShare, localPath, offset)
	if err != nil {
		return TransferResult{}, err
	}
	n, digest, dlErr := s.remote.Download(ctx, peerAddr, remoteShare, remotePath, offset, wc)
	closeErr := wc.Close()
	if dlErr != nil {
		return TransferResult{}, dlErr
	}
	if closeErr != nil {
		return TransferResult{}, closeErr
	}
	return TransferResult{Bytes: n, SHA256: digest}, nil
}

// CopyLocalToRemote uploads a file from a local share into a remote peer's share and verifies SHA-256.
func (s *TransferService) CopyLocalToRemote(ctx context.Context, localShare, localPath, peerAddr, remoteShare, remotePath string) (TransferResult, error) {
	rc, size, err := s.localFS.OpenRead(localShare, localPath, 0)
	if err != nil {
		return TransferResult{}, err
	}
	defer rc.Close()

	h := sha256.New()
	remoteDigest, err := s.remote.Upload(ctx, peerAddr, remoteShare, remotePath, io.TeeReader(rc, h))
	if err != nil {
		return TransferResult{}, err
	}
	localDigest := hex.EncodeToString(h.Sum(nil))
	if remoteDigest != "" && remoteDigest != localDigest {
		return TransferResult{}, fmt.Errorf("%w: upload sha256 mismatch", domain.ErrTamperedManifest)
	}
	return TransferResult{Bytes: size, SHA256: localDigest}, nil
}

