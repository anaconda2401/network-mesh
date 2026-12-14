package application_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"network/internal/adapters/fs_local"
	"network/internal/adapters/webdav_http"
	"network/internal/application"
	"network/internal/ports"
)

type failingMidTransferWebRTCClient struct {
	data      []byte
	failAfter int
}

func (f *failingMidTransferWebRTCClient) ListShares(_ context.Context, _ string) ([]ports.ShareInfo, error) {
	return nil, errors.New("webrtc unavailable")
}
func (f *failingMidTransferWebRTCClient) ReadDir(_ context.Context, _, _, _ string) ([]ports.FileEntry, error) {
	return nil, errors.New("webrtc unavailable")
}
func (f *failingMidTransferWebRTCClient) Upload(_ context.Context, _, _, _ string, _ io.Reader) (string, error) {
	return "", errors.New("webrtc unavailable")
}
func (f *failingMidTransferWebRTCClient) Download(_ context.Context, _, _, _ string, offset int64, dst io.Writer) (int64, string, error) {
	chunk := f.data[offset : int(offset)+f.failAfter]
	n, _ := dst.Write(chunk)
	return int64(n), "", errors.New("simulated webrtc datachannel disconnect mid-transfer")
}

func TestTransportRouterWebRTCFailoverToWireGuardWithResume(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	payload := bytes.Repeat([]byte("FAILOVER-RESUME-DATA-"), 2000)
	_ = os.WriteFile(filepath.Join(dir, "video.bin"), payload, 0o600)
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	fs := fs_local.NewLocalFS()
	_ = fs.RegisterShare("media", "Media", dir)

	srv, _ := webdav_http.NewServer(fs)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srv.Serve(ctx, ln) }()

	wgClient := webdav_http.NewClient((&net.Dialer{}).DialContext)
	webrtcFlaky := &failingMidTransferWebRTCClient{
		data:      payload,
		failAfter: 4096, // Fail after 4 KB
	}

	router, err := application.NewTransportRouter(webrtcFlaky, wgClient, nil)
	if err != nil {
		t.Fatalf("NewTransportRouter: %v", err)
	}

	var out bytes.Buffer
	n, gotHex, err := router.Download(ctx, ln.Addr().String(), "media", "video.bin", 0, &out)
	if err != nil {
		t.Fatalf("TransportRouter.Download failover failed: %v", err)
	}
	if n != int64(len(payload)) || gotHex != wantHex || !bytes.Equal(out.Bytes(), payload) {
		t.Fatalf("failover result mismatch: n=%d/%d sha=%s/%s", n, len(payload), gotHex, wantHex)
	}
	if router.ActiveTier(ln.Addr().String()) != application.TierWireGuard {
		t.Fatalf("expected active tier wireguard after failover, got %s", router.ActiveTier(ln.Addr().String()))
	}
}

