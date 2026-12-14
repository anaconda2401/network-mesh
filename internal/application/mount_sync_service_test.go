package application_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"network/internal/adapters/fs_local"
	"network/internal/adapters/webdav_http"
	"network/internal/adapters/webdav_mount"
	"network/internal/application"
)

func TestWebDAVMountAndDeltaSync(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dirA := t.TempDir()
	dirB := t.TempDir()

	_ = os.WriteFile(filepath.Join(dirA, "readme.txt"), []byte("hello-webdav-mount"), 0o600)
	_ = os.MkdirAll(filepath.Join(dirA, "sub"), 0o700)
	_ = os.WriteFile(filepath.Join(dirA, "sub", "nested.txt"), []byte("nested-data"), 0o600)

	fsA := fs_local.NewLocalFS()
	_ = fsA.RegisterShare("docs", "Docs", dirA)
	fsB := fs_local.NewLocalFS()
	_ = fsB.RegisterShare("local-sync", "Sync", dirB)

	srvA, _ := webdav_http.NewServer(fsA)
	lnA, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srvA.Serve(ctx, lnA) }()

	clientB := webdav_http.NewClient((&net.Dialer{}).DialContext)

	// 1. Test loopback WebDAV Mount Gateway
	gw := webdav_mount.NewGateway(clientB)
	gwAddr, err := gw.Start(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Gateway.Start: %v", err)
	}

	resp, err := http.Get("http://" + gwAddr + "/peers/" + lnA.Addr().String() + "/docs/readme.txt")
	if err != nil {
		t.Fatalf("GET via WebDAV mount gateway: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "hello-webdav-mount" {
		t.Fatalf("unexpected WebDAV body: %q", body)
	}

	// 2. Test rsync-style incremental delta sync
	transferB, _ := application.NewTransferService(fsB, clientB)
	syncSvc, _ := application.NewMountSyncService(fsB, clientB, transferB)

	sum1, err := syncSvc.SyncRemoteFolder(ctx, lnA.Addr().String(), "docs", "local-sync")
	if err != nil {
		t.Fatalf("SyncRemoteFolder 1: %v", err)
	}
	if sum1.CopiedFiles != 2 || sum1.SkippedFiles != 0 {
		t.Fatalf("expected 2 copied, 0 skipped; got %+v", sum1)
	}

	// Second sync should skip both unchanged files
	sum2, err := syncSvc.SyncRemoteFolder(ctx, lnA.Addr().String(), "docs", "local-sync")
	if err != nil {
		t.Fatalf("SyncRemoteFolder 2: %v", err)
	}
	if sum2.CopiedFiles != 0 || sum2.SkippedFiles != 2 {
		t.Fatalf("expected 0 copied, 2 skipped; got %+v", sum2)
	}
}

