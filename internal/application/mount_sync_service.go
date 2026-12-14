package application

import (
	"context"
	"fmt"
	"path"

	"network/internal/domain"
	"network/internal/ports"
)

// SyncSummary reports files copied and skipped during rsync-style incremental delta sync.
type SyncSummary struct {
	CopiedFiles  int   `json:"copied_files"`
	SkippedFiles int   `json:"skipped_files"`
	BytesCopied  int64 `json:"bytes_copied"`
}

// MountSyncService orchestrates rsync-style incremental folder synchronization
// between local and remote shares.
type MountSyncService struct {
	localFS  ports.SandboxedFS
	remote   ports.RemoteShareClient
	transfer *TransferService
}

// NewMountSyncService constructs a MountSyncService.
func NewMountSyncService(localFS ports.SandboxedFS, remote ports.RemoteShareClient, transfer *TransferService) (*MountSyncService, error) {
	if localFS == nil || remote == nil || transfer == nil {
		return nil, fmt.Errorf("%w: localFS, remote, and transfer are required", domain.ErrInvalidInput)
	}
	return &MountSyncService{
		localFS:  localFS,
		remote:   remote,
		transfer: transfer,
	}, nil
}

// SyncRemoteFolder incrementally synchronizes remoteShare -> localShare, skipping
// files whose local Size and ModTime already match the remote metadata.
func (s *MountSyncService) SyncRemoteFolder(ctx context.Context, peerAddr, remoteShare, localShare string) (SyncSummary, error) {
	var summary SyncSummary
	if err := s.syncDir(ctx, peerAddr, remoteShare, localShare, "", &summary); err != nil {
		return summary, err
	}
	return summary, nil
}

func (s *MountSyncService) syncDir(ctx context.Context, peerAddr, remoteShare, localShare, relDir string, summary *SyncSummary) error {
	entries, err := s.remote.ReadDir(ctx, peerAddr, remoteShare, relDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		relPath := entry.Name
		if relDir != "" {
			relPath = path.Join(relDir, entry.Name)
		}
		if entry.IsDir {
			_ = s.localFS.Mkdir(localShare, relPath)
			if err := s.syncDir(ctx, peerAddr, remoteShare, localShare, relPath, summary); err != nil {
				return err
			}
			continue
		}

		localStat, statErr := s.localFS.Stat(localShare, relPath)
		if statErr == nil && !localStat.IsDir && localStat.Size == entry.Size &&
			(entry.ModTime == 0 || localStat.ModTime >= entry.ModTime) {
			summary.SkippedFiles++
			continue
		}

		res, err := s.transfer.CopyRemoteToLocal(ctx, peerAddr, remoteShare, relPath, localShare, relPath, 0)
		if err != nil {
			return err
		}
		summary.CopiedFiles++
		summary.BytesCopied += res.Bytes
	}
	return nil
}

