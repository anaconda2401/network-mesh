package fs_local_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"network/internal/adapters/fs_local"
	"network/internal/domain"
)

func TestLocalFSSecurityContainment(t *testing.T) {
	shared := t.TempDir()
	outside := t.TempDir()

	secret := filepath.Join(outside, "secret.txt")
	_ = os.WriteFile(secret, []byte("classified"), 0o600)
	_ = os.WriteFile(filepath.Join(shared, "hello.txt"), []byte("world"), 0o600)

	fs := fs_local.NewLocalFS()

	// Unshared access denied
	if _, _, err := fs.OpenRead("unknown", "hello.txt", 0); !errors.Is(err, domain.ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied for unknown share, got %v", err)
	}

	if err := fs.RegisterShare("docs", "Docs", shared); err != nil {
		t.Fatalf("RegisterShare: %v", err)
	}

	// Traversal attempts
	for _, bad := range []string{"../secret.txt", "..\\secret.txt", "/etc/passwd", "C:\\Windows\\win.ini", ""} {
		if _, _, err := fs.OpenRead("docs", bad, 0); !errors.Is(err, domain.ErrAccessDenied) {
			t.Fatalf("expected ErrAccessDenied for %q, got %v", bad, err)
		}
	}

	// Symlink escape attempt
	link := filepath.Join(shared, "escape")
	if err := os.Symlink(secret, link); err == nil {
		if _, _, err := fs.OpenRead("docs", "escape", 0); !errors.Is(err, domain.ErrAccessDenied) {
			t.Fatalf("expected ErrAccessDenied on symlink escape, got %v", err)
		}
	}

	// Valid read & dir listing
	entries, err := fs.ReadDir("docs", "")
	if err != nil || len(entries) == 0 {
		t.Fatalf("ReadDir failed: len=%d err=%v", len(entries), err)
	}
}

