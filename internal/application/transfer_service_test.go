package application_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"testing"

	"network/internal/adapters/fs_local"
	"network/internal/adapters/webdav_http"
	"network/internal/application"
)

func TestMultiMegabyteCrossPeerCopyPasteSHA256(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dirA := t.TempDir()
	dirB := t.TempDir()

	// 4 MB payload
	payload := bytes.Repeat([]byte("NETWORK-CORE-WEBDAV-SHA256-CHUNK-"), 128*1024)
	srcFile := filepath.Join(dirA, "big.bin")
	if err := os.WriteFile(srcFile, payload, 0o600); err != nil {
		t.Fatalf("write big.bin: %v", err)
	}
	expectedSum := sha256.Sum256(payload)
	expectedHex := hex.EncodeToString(expectedSum[:])

	fsA := fs_local.NewLocalFS()
	if err := fsA.RegisterShare("share-a", "Share A", dirA); err != nil {
		t.Fatalf("RegisterShare A: %v", err)
	}
	fsB := fs_local.NewLocalFS()
	if err := fsB.RegisterShare("share-b", "Share B", dirB); err != nil {
		t.Fatalf("RegisterShare B: %v", err)
	}

	srvA, err := webdav_http.NewServer(fsA)
	if err != nil {
		t.Fatalf("NewServer A: %v", err)
	}
	lnA, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen A: %v", err)
	}
	go func() { _ = srvA.Serve(ctx, lnA) }()

	clientB := webdav_http.NewClient((&net.Dialer{}).DialContext)
	transferB, err := application.NewTransferService(fsB, clientB)
	if err != nil {
		t.Fatalf("NewTransferService B: %v", err)
	}

	res, err := transferB.CopyRemoteToLocal(ctx, lnA.Addr().String(), "share-a", "big.bin", "share-b", "copied.bin", 0)
	if err != nil {
		t.Fatalf("CopyRemoteToLocal: %v", err)
	}
	if res.Bytes != int64(len(payload)) || res.SHA256 != expectedHex {
		t.Fatalf("copy mismatch: bytes=%d sha256=%s wantBytes=%d wantSHA=%s", res.Bytes, res.SHA256, len(payload), expectedHex)
	}

	// Verify upload (CopyLocalToRemote)
	resUp, err := transferB.CopyLocalToRemote(ctx, "share-b", "copied.bin", lnA.Addr().String(), "share-a", "uploaded.bin")
	if err != nil {
		t.Fatalf("CopyLocalToRemote: %v", err)
	}
	if resUp.SHA256 != expectedHex {
		t.Fatalf("upload sha256 mismatch: got %s want %s", resUp.SHA256, expectedHex)
	}
}

