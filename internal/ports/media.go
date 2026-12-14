package ports

import "context"

// RealtimeMediaEngine abstracts optional low-latency audio/control tracks.
type RealtimeMediaEngine interface {
	Start(ctx context.Context, peerID string) error
	Stop(peerID string) error
	Close() error
}

