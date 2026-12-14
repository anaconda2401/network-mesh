package application

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"network/internal/domain/mesh"
	"network/internal/ports"
)

// ControlService serves the Network Console SPA and loopback REST control API on 127.0.0.1.
type ControlService struct {
	localID    string
	nodeName   string
	overlayIP  string
	davURL     string
	socks5Addr string
	brokerURL  string
	namespace  string
	adminPriv  ed25519.PrivateKey
	authToken  string

	orch     *MeshOrchestrator
	trust    *TrustService
	registry *mesh.Registry
	fs       ports.SandboxedFS
	transfer *TransferService
	overlay  ports.OverlayNetwork
	ui       http.Handler

	httpSrv  *http.Server
	mu       sync.Mutex
	forwards []net.Listener
}

// NewControlService initializes the loopback control API and Network Console provider.
func NewControlService(
	localID string,
	overlayIP string,
	brokerURL string,
	namespace string,
	adminPriv ed25519.PrivateKey,
	orch *MeshOrchestrator,
	trust *TrustService,
	registry *mesh.Registry,
	fs ports.SandboxedFS,
	transfer *TransferService,
	overlay ports.OverlayNetwork,
	ui http.Handler,
) *ControlService {
	var tok [16]byte
	_, _ = rand.Read(tok[:])

	cs := &ControlService{
		localID:   localID,
		overlayIP: overlayIP,
		brokerURL: brokerURL,
		namespace: namespace,
		adminPriv: adminPriv,
		authToken: hex.EncodeToString(tok[:]),
		orch:      orch,
		trust:     trust,
		registry:  registry,
		fs:        fs,
		transfer:  transfer,
		overlay:   overlay,
		ui:        ui,
	}

	mux := http.NewServeMux()
	if ui != nil {
		mux.Handle("/", ui)
	}
	mux.HandleFunc("GET /api/v1/status", cs.withAuth(cs.handleStatus))
	mux.HandleFunc("GET /api/v1/peers", cs.withAuth(cs.handlePeers))
	mux.HandleFunc("POST /api/v1/peers/connect", cs.withAuth(cs.handleConnect))
	mux.HandleFunc("POST /api/v1/pairing/invite", cs.withAuth(cs.handleInvite))
	mux.HandleFunc("GET /api/v1/shares", cs.withAuth(cs.handleListShares))
	mux.HandleFunc("POST /api/v1/shares", cs.withAuth(cs.handleAddShare))
	mux.HandleFunc("DELETE /api/v1/shares", cs.withAuth(cs.handleRemoveShare))
	mux.HandleFunc("GET /api/v1/remote/browse", cs.withAuth(cs.handleRemoteBrowse))
	mux.HandleFunc("POST /api/v1/transfer/copy", cs.withAuth(cs.handleCopy))

	cs.httpSrv = &http.Server{
		Handler:           withPrivateNetworkCORS(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}
	return cs
}

func withPrivateNetworkCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		} else {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Private-Network", "true")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// AuthToken returns the generated per-session bearer token.
func (c *ControlService) AuthToken() string {
	return c.authToken
}

// Start binds to addr (e.g. "127.0.0.1:0") and returns the active listener address.
func (c *ControlService) Start(ctx context.Context, addr string) (string, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = c.httpSrv.Shutdown(shutdownCtx)
		c.mu.Lock()
		for _, f := range c.forwards {
			_ = f.Close()
		}
		c.forwards = nil
		c.mu.Unlock()
	}()

	go func() {
		err := c.httpSrv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = err
		}
	}()

	return ln.Addr().String(), nil
}

func (c *ControlService) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hdr := r.Header.Get("Authorization")
		tok := strings.TrimPrefix(hdr, "Bearer ")
		if tok == "" {
			tok = r.URL.Query().Get("token")
		}
		if tok != c.authToken {
			writeControlJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

// SetNodeMetadata configures display name and local gateway endpoints reported by /api/v1/status.
func (c *ControlService) SetNodeMetadata(nodeName, davURL, socks5Addr string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nodeName = nodeName
	c.davURL = davURL
	c.socks5Addr = socks5Addr
}

func (c *ControlService) handleStatus(w http.ResponseWriter, _ *http.Request) {
	sessions := []PeerStatus{}
	if c.orch != nil {
		sessions = c.orch.Status()
	}
	c.mu.Lock()
	nodeName := c.nodeName
	davURL := c.davURL
	socks5Addr := c.socks5Addr
	c.mu.Unlock()
	if nodeName == "" {
		nodeName = c.localID
	}
	writeControlJSON(w, http.StatusOK, map[string]any{
		"local_id":         c.localID,
		"node_name":        nodeName,
		"overlay_ip":       c.overlayIP,
		"role":             "ADMIN",
		"active_transport": string(TierWireGuard),
		"dav_url":          davURL,
		"socks5_addr":      socks5Addr,
		"sessions":         sessions,
	})
}

func (c *ControlService) handlePeers(w http.ResponseWriter, _ *http.Request) {
	writeControlJSON(w, http.StatusOK, map[string]any{"peers": c.registry.List()})
}

func (c *ControlService) handleConnect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PeerID string `json:"peer_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PeerID == "" {
		writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": "peer_id is required"})
		return
	}
	if c.orch == nil {
		writeControlJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signalling broker not configured"})
		return
	}
	if err := c.orch.ConnectPeer(r.Context(), req.PeerID); err != nil {
		writeControlJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeControlJSON(w, http.StatusOK, map[string]string{"status": "connected", "peer_id": req.PeerID})
}

func (c *ControlService) handleInvite(w http.ResponseWriter, _ *http.Request) {
	tok, err := c.trust.CreateInviteToken(c.adminPriv, c.brokerURL, c.namespace, 15*time.Minute, time.Now())
	if err != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeControlJSON(w, http.StatusOK, map[string]string{"token": tok})
}

func (c *ControlService) handleListShares(w http.ResponseWriter, _ *http.Request) {
	writeControlJSON(w, http.StatusOK, c.fs.ListShares())
}

func (c *ControlService) handleAddShare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ShareID string `json:"share_id"`
		Name    string `json:"name"`
		Root    string `json:"root"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if err := c.fs.RegisterShare(req.ShareID, req.Name, req.Root); err != nil {
		writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeControlJSON(w, http.StatusOK, map[string]string{"status": "registered", "share_id": req.ShareID})
}

func (c *ControlService) handleRemoveShare(w http.ResponseWriter, r *http.Request) {
	shareID := r.URL.Query().Get("share_id")
	_ = c.fs.RemoveShare(shareID)
	writeControlJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

func (c *ControlService) handleRemoteBrowse(w http.ResponseWriter, r *http.Request) {
	peerAddr := r.URL.Query().Get("peer_addr")
	shareID := r.URL.Query().Get("share_id")
	relPath := r.URL.Query().Get("path")
	if shareID == "" {
		shares, err := c.transfer.ListRemoteShares(r.Context(), peerAddr)
		if err != nil {
			writeControlJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeControlJSON(w, http.StatusOK, shares)
		return
	}
	entries, err := c.transfer.BrowseRemote(r.Context(), peerAddr, shareID, relPath)
	if err != nil {
		writeControlJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeControlJSON(w, http.StatusOK, entries)
}

func (c *ControlService) handleCopy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Direction   string `json:"direction"` // "pull" or "push"
		PeerAddr    string `json:"peer_addr"`
		RemoteShare string `json:"remote_share"`
		RemotePath  string `json:"remote_path"`
		LocalShare  string `json:"local_share"`
		LocalPath   string `json:"local_path"`
		Offset      int64  `json:"offset"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	var res TransferResult
	var err error
	if req.Direction == "push" {
		res, err = c.transfer.CopyLocalToRemote(r.Context(), req.LocalShare, req.LocalPath, req.PeerAddr, req.RemoteShare, req.RemotePath)
	} else {
		res, err = c.transfer.CopyRemoteToLocal(r.Context(), req.PeerAddr, req.RemoteShare, req.RemotePath, req.LocalShare, req.LocalPath, req.Offset)
	}
	if err != nil {
		writeControlJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeControlJSON(w, http.StatusOK, res)
}

func writeControlJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
