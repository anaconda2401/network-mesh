//go:build !js

package fs_local

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"network/internal/domain"
	"network/internal/ports"
)

type shareEntry struct {
	info ports.ShareInfo
	root string
}

// LocalFS implements ports.SandboxedFS for desktop and Termux OS filesystems
// with strict symlink & path-traversal containment and default-deny share IDs.
type LocalFS struct {
	mu     sync.RWMutex
	shares map[string]shareEntry
}

// NewLocalFS initializes an empty default-deny LocalFS.
func NewLocalFS() *LocalFS {
	return &LocalFS{
		shares: make(map[string]shareEntry),
	}
}

// RegisterShare registers a local directory under shareID after canonicalizing its path.
func (fs *LocalFS) RegisterShare(shareID, name, rootPath string) error {
	if shareID == "" || rootPath == "" {
		return fmt.Errorf("%w: shareID and rootPath are required", domain.ErrInvalidInput)
	}
	abs, err := filepath.Abs(rootPath)
	if err != nil {
		return fmt.Errorf("abs share root: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return fmt.Errorf("stat share root: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: share root must be a directory", domain.ErrInvalidInput)
	}
	realRoot, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return fmt.Errorf("eval symlinks on share root: %w", err)
	}
	if name == "" {
		name = filepath.Base(realRoot)
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.shares[shareID] = shareEntry{
		info: ports.ShareInfo{
			ShareID: shareID,
			Name:    name,
			Root:    realRoot,
		},
		root: realRoot,
	}
	return nil
}

// RemoveShare unregisters a shared folder.
func (fs *LocalFS) RemoveShare(shareID string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	delete(fs.shares, shareID)
	return nil
}

// ListShares returns all registered shares.
func (fs *LocalFS) ListShares() []ports.ShareInfo {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	out := make([]ports.ShareInfo, 0, len(fs.shares))
	for _, s := range fs.shares {
		out = append(out, s.info)
	}
	return out
}

func (fs *LocalFS) getShareRoot(shareID string) (string, error) {
	fs.mu.RLock()
	entry, ok := fs.shares[shareID]
	fs.mu.RUnlock()
	if !ok {
		return "", fmt.Errorf("%w: unknown share %q", domain.ErrAccessDenied, shareID)
	}
	return entry.root, nil
}

func (fs *LocalFS) resolveExisting(shareID, relPath string, allowRoot bool) (string, error) {
	root, err := fs.getShareRoot(shareID)
	if err != nil {
		return "", err
	}
	candidate, err := resolveLexical(root, relPath, allowRoot)
	if err != nil {
		return "", err
	}
	evaled, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("stat %s: %w", relPath, err)
		}
		return "", fmt.Errorf("%w: symlink resolution failed: %v", domain.ErrAccessDenied, err)
	}
	if !isWithinRoot(root, evaled, allowRoot) {
		return "", fmt.Errorf("%w: symlink escape blocked", domain.ErrAccessDenied)
	}
	return evaled, nil
}

func (fs *LocalFS) resolveForWrite(shareID, relPath string) (string, error) {
	root, err := fs.getShareRoot(shareID)
	if err != nil {
		return "", err
	}
	candidate, err := resolveLexical(root, relPath, false)
	if err != nil {
		return "", err
	}

	if info, err := os.Lstat(candidate); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			evaled, err := filepath.EvalSymlinks(candidate)
			if err != nil || !isWithinRoot(root, evaled, false) {
				return "", fmt.Errorf("%w: symlink target escape blocked", domain.ErrAccessDenied)
			}
		}
	}

	dir := filepath.Dir(candidate)
	for {
		if _, err := os.Lstat(dir); err == nil {
			evalDir, err := filepath.EvalSymlinks(dir)
			if err != nil || !isWithinRoot(root, evalDir, true) {
				return "", fmt.Errorf("%w: ancestor symlink escape blocked", domain.ErrAccessDenied)
			}
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("%w: invalid parent path", domain.ErrAccessDenied)
		}
		dir = parent
	}
	return candidate, nil
}

func resolveLexical(root, relPath string, allowRoot bool) (string, error) {
	if strings.ContainsRune(relPath, 0) || filepath.IsAbs(relPath) ||
		strings.HasPrefix(relPath, "/") || strings.HasPrefix(relPath, "\\") ||
		filepath.VolumeName(relPath) != "" || (len(relPath) >= 2 && relPath[1] == ':') {
		return "", fmt.Errorf("%w: invalid relative path", domain.ErrAccessDenied)
	}
	normalized := strings.ReplaceAll(relPath, "\\", "/")
	if normalized == "" || normalized == "." {
		if allowRoot {
			return root, nil
		}
		return "", fmt.Errorf("%w: empty file path", domain.ErrAccessDenied)
	}
	candidate := filepath.Join(root, filepath.FromSlash(normalized))
	if !isWithinRoot(root, candidate, allowRoot) {
		return "", fmt.Errorf("%w: path traversal blocked", domain.ErrAccessDenied)
	}
	return candidate, nil
}

func isWithinRoot(root, target string, allowRoot bool) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return allowRoot
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

func (fs *LocalFS) ReadDir(shareID, relPath string) ([]ports.FileEntry, error) {
	dir, err := fs.resolveExisting(shareID, relPath, true)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]ports.FileEntry, 0, len(entries))
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, ports.FileEntry{
			Name:    e.Name(),
			IsDir:   e.IsDir(),
			Size:    info.Size(),
			ModTime: info.ModTime().Unix(),
		})
	}
	return out, nil
}

func (fs *LocalFS) Stat(shareID, relPath string) (ports.FileEntry, error) {
	path, err := fs.resolveExisting(shareID, relPath, true)
	if err != nil {
		return ports.FileEntry{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return ports.FileEntry{}, err
	}
	return ports.FileEntry{
		Name:    info.Name(),
		IsDir:   info.IsDir(),
		Size:    info.Size(),
		ModTime: info.ModTime().Unix(),
	}, nil
}

func (fs *LocalFS) OpenRead(shareID, relPath string, offset int64) (io.ReadCloser, int64, error) {
	if offset < 0 {
		return nil, 0, fmt.Errorf("%w: negative offset", domain.ErrInvalidInput)
	}
	path, err := fs.resolveExisting(shareID, relPath, false)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, 0, err
		}
	}
	return f, info.Size(), nil
}

func (fs *LocalFS) OpenWrite(shareID, relPath string, offset int64) (io.WriteCloser, error) {
	if offset < 0 {
		return nil, fmt.Errorf("%w: negative offset", domain.ErrInvalidInput)
	}
	path, err := fs.resolveForWrite(shareID, relPath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	flags := os.O_CREATE | os.O_WRONLY
	if offset == 0 {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, err
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return f, nil
}

func (fs *LocalFS) Mkdir(shareID, relPath string) error {
	path, err := fs.resolveForWrite(shareID, relPath)
	if err != nil {
		return err
	}
	return os.MkdirAll(path, 0o700)
}

func (fs *LocalFS) Remove(shareID, relPath string) error {
	path, err := fs.resolveExisting(shareID, relPath, false)
	if err != nil {
		return err
	}
	return os.RemoveAll(path)
}

var _ ports.SandboxedFS = (*LocalFS)(nil)

