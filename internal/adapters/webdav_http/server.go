package webdav_http

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"network/internal/domain"
	"network/internal/ports"
)

// Server exposes a SandboxedFS over HTTP with byte-range resumption and SHA-256 headers.
type Server struct {
	fs      ports.SandboxedFS
	httpSrv *http.Server
}

// NewServer constructs a shared-folder HTTP/WebDAV server.
func NewServer(fs ports.SandboxedFS) (*Server, error) {
	if fs == nil {
		return nil, fmt.Errorf("%w: sandboxed fs is required", domain.ErrInvalidInput)
	}
	s := &Server{fs: fs}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /shares", s.handleListShares)
	mux.HandleFunc("GET /shares/{shareID}/list", s.handleListDir)
	mux.HandleFunc("GET /shares/{shareID}/file", s.handleDownload)
	mux.HandleFunc("PUT /shares/{shareID}/file", s.handleUpload)
	mux.HandleFunc("POST /shares/{shareID}/mkdir", s.handleMkdir)

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s, nil
}

// Serve accepts incoming requests on ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.httpSrv.Shutdown(shutdownCtx)
	}()

	err := s.httpSrv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) handleListShares(w http.ResponseWriter, _ *http.Request) {
	shares := s.fs.ListShares()
	// Strip local host root paths before sending over the network.
	sanitized := make([]ports.ShareInfo, 0, len(shares))
	for _, sh := range shares {
		sanitized = append(sanitized, ports.ShareInfo{
			ShareID: sh.ShareID,
			Name:    sh.Name,
		})
	}
	writeJSON(w, http.StatusOK, sanitized)
}

func (s *Server) handleListDir(w http.ResponseWriter, r *http.Request) {
	shareID := r.PathValue("shareID")
	relPath := r.URL.Query().Get("path")
	entries, err := s.fs.ReadDir(shareID, relPath)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	shareID := r.PathValue("shareID")
	relPath := r.URL.Query().Get("path")

	var offset int64
	if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
		spec := strings.TrimPrefix(rng, "bytes=")
		startStr, _, _ := strings.Cut(spec, "-")
		if parsed, err := strconv.ParseInt(startStr, 10, 64); err == nil && parsed > 0 {
			offset = parsed
		}
	}

	rc, totalSize, err := s.fs.OpenRead(shareID, relPath, offset)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer rc.Close()

	// Compute SHA-256 of the slice being served by streaming into a TeeReader?
	// HTTP trailers require declaring Trailer header before WriteHeader.
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Trailer", "X-Content-SHA256")
	w.Header().Set("X-Total-Size", strconv.FormatInt(totalSize, 10))
	if offset > 0 && offset < totalSize {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, totalSize-1, totalSize))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}

	h := sha256.New()
	_, _ = io.Copy(w, io.TeeReader(rc, h))
	w.Header().Set("X-Content-SHA256", hex.EncodeToString(h.Sum(nil)))
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	shareID := r.PathValue("shareID")
	relPath := r.URL.Query().Get("path")

	wc, err := s.fs.OpenWrite(shareID, relPath, 0)
	if err != nil {
		writeErr(w, err)
		return
	}

	h := sha256.New()
	_, copyErr := io.Copy(wc, io.TeeReader(r.Body, h))
	closeErr := wc.Close()
	if copyErr != nil {
		writeErr(w, copyErr)
		return
	}
	if closeErr != nil {
		writeErr(w, closeErr)
		return
	}

	digest := hex.EncodeToString(h.Sum(nil))
	if expected := r.Header.Get("X-Content-SHA256"); expected != "" && expected != digest {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "sha256 mismatch"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"sha256": digest})
}

func (s *Server) handleMkdir(w http.ResponseWriter, r *http.Request) {
	shareID := r.PathValue("shareID")
	relPath := r.URL.Query().Get("path")
	if err := s.fs.Mkdir(shareID, relPath); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func writeErr(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	if errors.Is(err, domain.ErrAccessDenied) {
		code = http.StatusForbidden
	} else if errors.Is(err, domain.ErrInvalidInput) {
		code = http.StatusBadRequest
	}
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

