package mock

import (
	"context"
	"sync"

	"network/internal/domain"
	"network/internal/ports"
)

// SignallingBroker is a deterministic in-memory pub/sub broker for unit and race testing.
type SignallingBroker struct {
	mu     sync.RWMutex
	subs   map[string][]ports.SignallingHandler
	closed bool
}

// NewSignallingBroker creates an in-memory SignallingTransport.
func NewSignallingBroker() *SignallingBroker {
	return &SignallingBroker{
		subs: make(map[string][]ports.SignallingHandler),
	}
}

func (b *SignallingBroker) Publish(ctx context.Context, topic string, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return domain.ErrClosed
	}
	handlers := append([]ports.SignallingHandler(nil), b.subs[topic]...)
	b.mu.RUnlock()

	msg := ports.SignallingMessage{
		Topic:   topic,
		Payload: append([]byte(nil), payload...),
	}
	for _, h := range handlers {
		h(ctx, msg)
	}
	return nil
}

func (b *SignallingBroker) Subscribe(ctx context.Context, topic string, handler ports.SignallingHandler) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return domain.ErrClosed
	}
	b.subs[topic] = append(b.subs[topic], handler)
	return nil
}

func (b *SignallingBroker) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	b.subs = nil
	return nil
}

