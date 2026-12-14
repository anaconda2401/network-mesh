package webdav_http

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"network/internal/domain"
	"network/internal/ports"
)

// Client implements ports.RemoteShareClient over an OverlayNetwork (or standard dialer).
type Client struct {
	httpClient *http.Client
}

// NewClient creates a RemoteShareClient dialing through the provided dial function.
func NewClient(dialCtx func(ctx context.Context, network, addr string) (net.Conn, error)) *Client {
	tr := &http.Transport{
		DialContext: dialCtx,
	}
	return &Client{
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   60 * time.Second,
		},
	}
}

func (c *Client) ListShares(ctx context.Context, peerAddr string) ([]ports.ShareInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+peerAddr+"/shares", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%w: remote status %d", domain.ErrAccessDenied, resp.StatusCode)
	}
	var shares []ports.ShareInfo
	if err := json.NewDecoder(resp.Body).Decode(&shares); err != nil {
		return nil, err
	}
	return shares, nil
}

func (c *Client) ReadDir(ctx context.Context, peerAddr, shareID, relPath string) ([]ports.FileEntry, error) {
	u := fmt.Sprintf("http://%s/shares/%s/list?path=%s", peerAddr, url.PathEscape(shareID), url.QueryEscape(relPath))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%w: remote status %d", domain.ErrAccessDenied, resp.StatusCode)
	}
	var entries []ports.FileEntry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func (c *Client) Download(ctx context.Context, peerAddr, shareID, relPath string, offset int64, dst io.Writer) (int64, string, error) {
	u := fmt.Sprintf("http://%s/shares/%s/file?path=%s", peerAddr, url.PathEscape(shareID), url.QueryEscape(relPath))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, "", err
	}
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, "", fmt.Errorf("%w: remote status %d", domain.ErrAccessDenied, resp.StatusCode)
	}

	h := sha256.New()
	n, err := io.Copy(dst, io.TeeReader(resp.Body, h))
	if err != nil {
		return n, "", err
	}
	actualDigest := hex.EncodeToString(h.Sum(nil))
	if expected := resp.Trailer.Get("X-Content-SHA256"); expected != "" && expected != actualDigest {
		return n, actualDigest, fmt.Errorf("%w: sha256 mismatch: got %s want %s", domain.ErrTamperedManifest, actualDigest, expected)
	}
	return n, actualDigest, nil
}

func (c *Client) Upload(ctx context.Context, peerAddr, shareID, relPath string, src io.Reader) (string, error) {
	u := fmt.Sprintf("http://%s/shares/%s/file?path=%s", peerAddr, url.PathEscape(shareID), url.QueryEscape(relPath))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, src)
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("%w: remote status %d", domain.ErrAccessDenied, resp.StatusCode)
	}
	var out struct {
		SHA256 string `json:"sha256"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	return out.SHA256, nil
}

var _ ports.RemoteShareClient = (*Client)(nil)

