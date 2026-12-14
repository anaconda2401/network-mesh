//go:build !js

package webdav_mount

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/net/webdav"

	"network/internal/ports"
)

// Gateway exposes remote peers' shared folders on a local loopback WebDAV server
// at http://127.0.0.1:<port>/peers/<peer_addr>/<share_id>/ for OS drive mounting.
type Gateway struct {
	remote  ports.RemoteShareClient
	httpSrv *http.Server
}

// NewGateway creates a loopback WebDAV mount gateway.
func NewGateway(remote ports.RemoteShareClient) *Gateway {
	g := &Gateway{remote: remote}
	g.httpSrv = &http.Server{
		Handler:           g,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return g
}

// Start binds to addr (e.g. "127.0.0.1:0") and returns the active address.
func (g *Gateway) Start(ctx context.Context, addr string) (string, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = g.httpSrv.Shutdown(shutdownCtx)
	}()
	go func() {
		err := g.httpSrv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = err
		}
	}()
	return ln.Addr().String(), nil
}

// ServeHTTP routes /peers/<peer_addr>/<share_id>/<rel_path...> to a webdav.Handler.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	trimmed := strings.TrimPrefix(r.URL.Path, "/peers/")
	if trimmed == r.URL.Path || trimmed == "" {
		http.NotFound(w, r)
		return
	}
	parts := strings.SplitN(trimmed, "/", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		http.NotFound(w, r)
		return
	}
	peerAddr := parts[0]
	shareID := parts[1]
	prefix := "/peers/" + peerAddr + "/" + shareID

	h := &webdav.Handler{
		Prefix: prefix,
		FileSystem: &remoteWebDAVFS{
			remote:   g.remote,
			peerAddr: peerAddr,
			shareID:  shareID,
		},
		LockSystem: webdav.NewMemLS(),
	}
	h.ServeHTTP(w, r)
}

type remoteWebDAVFS struct {
	remote   ports.RemoteShareClient
	peerAddr string
	shareID  string
}

func cleanRel(name string) string {
	p := path.Clean("/" + name)
	p = strings.TrimPrefix(p, "/")
	if p == "." {
		return ""
	}
	return p
}

func (f *remoteWebDAVFS) Mkdir(_ context.Context, _ string, _ os.FileMode) error {
	return os.ErrPermission
}

func (f *remoteWebDAVFS) OpenFile(ctx context.Context, name string, flag int, _ os.FileMode) (webdav.File, error) {
	rel := cleanRel(name)
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE) != 0 {
		return &remoteWriteFile{
			ctx:      ctx,
			remote:   f.remote,
			peerAddr: f.peerAddr,
			shareID:  f.shareID,
			relPath:  rel,
		}, nil
	}
	// Check if directory by listing.
	if rel == "" {
		entries, err := f.remote.ReadDir(ctx, f.peerAddr, f.shareID, "")
		if err != nil {
			return nil, os.ErrNotExist
		}
		return &remoteDirFile{name: "/", entries: entries}, nil
	}

	var buf bytes.Buffer
	_, _, err := f.remote.Download(ctx, f.peerAddr, f.shareID, rel, 0, &buf)
	if err != nil {
		// Try as directory
		entries, dirErr := f.remote.ReadDir(ctx, f.peerAddr, f.shareID, rel)
		if dirErr == nil {
			return &remoteDirFile{name: path.Base(rel), entries: entries}, nil
		}
		return nil, os.ErrNotExist
	}
	return &remoteReadFile{
		name:   path.Base(rel),
		reader: bytes.NewReader(buf.Bytes()),
		size:   int64(buf.Len()),
	}, nil
}

func (f *remoteWebDAVFS) RemoveAll(_ context.Context, _ string) error { return os.ErrPermission }
func (f *remoteWebDAVFS) Rename(_ context.Context, _, _ string) error { return os.ErrPermission }

func (f *remoteWebDAVFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	rel := cleanRel(name)
	if rel == "" {
		return staticFileInfo{name: f.shareID, isDir: true}, nil
	}
	parent := path.Dir(rel)
	if parent == "." {
		parent = ""
	}
	entries, err := f.remote.ReadDir(ctx, f.peerAddr, f.shareID, parent)
	if err != nil {
		return nil, os.ErrNotExist
	}
	base := path.Base(rel)
	for _, e := range entries {
		if e.Name == base {
			return staticFileInfo{
				name:    e.Name,
				isDir:   e.IsDir,
				size:    e.Size,
				modTime: time.Unix(e.ModTime, 0),
			}, nil
		}
	}
	return nil, os.ErrNotExist
}

type remoteReadFile struct {
	name   string
	reader *bytes.Reader
	size   int64
}

func (r *remoteReadFile) Read(p []byte) (int, error)               { return r.reader.Read(p) }
func (r *remoteReadFile) Seek(off int64, whence int) (int64, error) { return r.reader.Seek(off, whence) }
func (r *remoteReadFile) Write(_ []byte) (int, error)              { return 0, os.ErrPermission }
func (r *remoteReadFile) Close() error                             { return nil }
func (r *remoteReadFile) Readdir(_ int) ([]fs.FileInfo, error)     { return nil, os.ErrInvalid }
func (r *remoteReadFile) Stat() (fs.FileInfo, error) {
	return staticFileInfo{name: r.name, size: r.size}, nil
}

type remoteWriteFile struct {
	ctx      context.Context
	remote   ports.RemoteShareClient
	peerAddr string
	shareID  string
	relPath  string
	buf      bytes.Buffer
}

func (w *remoteWriteFile) Read(_ []byte) (int, error)         { return 0, io.EOF }
func (w *remoteWriteFile) Seek(_ int64, _ int) (int64, error) { return 0, os.ErrInvalid }
func (w *remoteWriteFile) Write(p []byte) (int, error)        { return w.buf.Write(p) }
func (w *remoteWriteFile) Readdir(_ int) ([]fs.FileInfo, error) { return nil, os.ErrInvalid }
func (w *remoteWriteFile) Stat() (fs.FileInfo, error) {
	return staticFileInfo{name: path.Base(w.relPath), size: int64(w.buf.Len())}, nil
}
func (w *remoteWriteFile) Close() error {
	_, err := w.remote.Upload(w.ctx, w.peerAddr, w.shareID, w.relPath, bytes.NewReader(w.buf.Bytes()))
	return err
}

type remoteDirFile struct {
	name    string
	entries []ports.FileEntry
	pos     int
}

func (d *remoteDirFile) Read(_ []byte) (int, error)         { return 0, os.ErrInvalid }
func (d *remoteDirFile) Seek(_ int64, _ int) (int64, error) { return 0, os.ErrInvalid }
func (d *remoteDirFile) Write(_ []byte) (int, error)        { return 0, os.ErrPermission }
func (d *remoteDirFile) Close() error                       { return nil }
func (d *remoteDirFile) Stat() (fs.FileInfo, error) {
	return staticFileInfo{name: d.name, isDir: true}, nil
}
func (d *remoteDirFile) Readdir(count int) ([]fs.FileInfo, error) {
	if d.pos >= len(d.entries) {
		if count > 0 {
			return nil, io.EOF
		}
		return nil, nil
	}
	end := len(d.entries)
	if count > 0 && d.pos+count < end {
		end = d.pos + count
	}
	out := make([]fs.FileInfo, 0, end-d.pos)
	for _, e := range d.entries[d.pos:end] {
		out = append(out, staticFileInfo{
			name:    e.Name,
			isDir:   e.IsDir,
			size:    e.Size,
			modTime: time.Unix(e.ModTime, 0),
		})
	}
	d.pos = end
	return out, nil
}

type staticFileInfo struct {
	name    string
	size    int64
	isDir   bool
	modTime time.Time
}

func (s staticFileInfo) Name() string { return s.name }
func (s staticFileInfo) Size() int64  { return s.size }
func (s staticFileInfo) Mode() fs.FileMode {
	if s.isDir {
		return fs.ModeDir | 0o755
	}
	return 0o644
}
func (s staticFileInfo) ModTime() time.Time { return s.modTime }
func (s staticFileInfo) IsDir() bool        { return s.isDir }
func (s staticFileInfo) Sys() any           { return nil }

