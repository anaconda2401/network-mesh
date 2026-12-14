package domain

import "errors"

// Sentinel errors for the Lapis Mesh domain layer.
// Infrastructure adapters must wrap these errors using fmt.Errorf("%w: ...", err).
var (
	ErrInvalidSignature  = errors.New("invalid cryptographic signature")
	ErrTamperedManifest  = errors.New("manifest failed integrity verification")
	ErrPeerRevoked       = errors.New("peer has been revoked")
	ErrPeerNotFound      = errors.New("peer not found in trust registry")
	ErrStaleVersion      = errors.New("stale monotonic version")
	ErrUnauthorized      = errors.New("peer is not authorized")
	ErrInvalidTransition = errors.New("invalid session state transition")
	ErrAccessDenied      = errors.New("access denied")
	ErrReplayDetected    = errors.New("replayed or expired message detected")
	ErrTimeout           = errors.New("operation timed out")
	ErrClosed            = errors.New("resource is closed")
	ErrInvalidInput      = errors.New("invalid input")
)

