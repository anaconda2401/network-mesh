package ports

import (
	"context"
	"io"
)

// FileEntry describes a file or directory inside a shared folder.
type FileEntry struct {
	Name    string `json:"name"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mod_time,omitempty"`
}

// ShareInfo describes a registered shared folder exposed by a node.
type ShareInfo struct {
	ShareID string `json:"share_id"`
	Name    string `json:"name"`
	Root    string `json:"root,omitempty"`
}

// HostStorageProvider abstracts OS filesystems and Android SAF DocumentTree storage.
type HostStorageProvider interface {
	ReadDir(shareID, relPath string) ([]FileEntry, error)
	Stat(shareID, relPath string) (FileEntry, error)
	OpenRead(shareID, relPath string, offset int64) (io.ReadCloser, int64, error)
	OpenWrite(shareID, relPath string, offset int64) (io.WriteCloser, error)
	Mkdir(shareID, relPath string) error
	Remove(shareID, relPath string) error
}

// SandboxedFS manages share registrations and enforces default-deny capability checks.
type SandboxedFS interface {
	HostStorageProvider
	RegisterShare(shareID, name, rootPath string) error
	RemoveShare(shareID string) error
	ListShares() []ShareInfo
}

// RemoteShareClient browses and transfers files from a remote peer over the overlay network.
type RemoteShareClient interface {
	ListShares(ctx context.Context, peerAddr string) ([]ShareInfo, error)
	ReadDir(ctx context.Context, peerAddr, shareID, relPath string) ([]FileEntry, error)
	Download(ctx context.Context, peerAddr, shareID, relPath string, offset int64, dst io.Writer) (int64, string, error)
	Upload(ctx context.Context, peerAddr, shareID, relPath string, src io.Reader) (string, error)
}
