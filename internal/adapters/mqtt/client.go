package mqtt

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	paho "github.com/eclipse/paho.mqtt.golang"

	"network/internal/domain"
	"network/internal/ports"
)

// ClientConfig is an alias for ports.SignallingConfig.
type ClientConfig = ports.SignallingConfig

// Client implements ports.SignallingBroker using Eclipse Paho MQTT.
type Client struct {
	client paho.Client
	mu     sync.Mutex
	subs   map[string]ports.SignallingHandler
	closed bool
	ctx    context.Context
	cancel context.CancelFunc
}

// NewClient connects to the configured MQTT broker with automatic exponential-backoff reconnect.
func NewClient(ctx context.Context, cfg ClientConfig) (*Client, error) {
	if cfg.BrokerURL == "" {
		return nil, fmt.Errorf("%w: mqtt broker URL is required", domain.ErrInvalidInput)
	}
	if cfg.ClientID == "" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		cfg.ClientID = "lapis-" + hex.EncodeToString(b[:])
	}
	if cfg.KeepAlive <= 0 {
		cfg.KeepAlive = 30 * time.Second
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 10 * time.Second
	}
	if cfg.MaxReconnectInt <= 0 {
		cfg.MaxReconnectInt = 30 * time.Second
	}

	cCtx, cancel := context.WithCancel(ctx)
	c := &Client{
		subs:   make(map[string]ports.SignallingHandler),
		ctx:    cCtx,
		cancel: cancel,
	}

	opts := paho.NewClientOptions().
		AddBroker(cfg.BrokerURL).
		SetClientID(cfg.ClientID).
		SetCleanSession(true).
		SetAutoReconnect(true).
		SetMaxReconnectInterval(cfg.MaxReconnectInt).
		SetKeepAlive(cfg.KeepAlive).
		SetConnectTimeout(cfg.ConnectTimeout).
		SetOrderMatters(false)

	if cfg.Username != "" {
		opts.SetUsername(cfg.Username)
		opts.SetPassword(cfg.Password)
	}

	opts.SetOnConnectHandler(func(pc paho.Client) {
		c.resubscribeAll(pc)
	})
	configurePlatformTransport(opts)

	c.client = paho.NewClient(opts)
	token := c.client.Connect()
	select {
	case <-ctx.Done():
		cancel()
		return nil, fmt.Errorf("%w: %v", domain.ErrTimeout, ctx.Err())
	case <-token.Done():
		if err := token.Error(); err != nil {
			cancel()
			return nil, fmt.Errorf("mqtt connect: %w", err)
		}
	}

	return c, nil
}

func (c *Client) resubscribeAll(pc paho.Client) {
	c.mu.Lock()
	subs := make(map[string]ports.SignallingHandler, len(c.subs))
	for t, h := range c.subs {
		subs[t] = h
	}
	c.mu.Unlock()

	for topic, handler := range subs {
		h := handler
		t := topic
		pc.Subscribe(t, 1, func(_ paho.Client, msg paho.Message) {
			h(c.ctx, ports.SignallingMessage{
				Topic:   msg.Topic(),
				Payload: append([]byte(nil), msg.Payload()...),
			})
		})
	}
}

// Publish sends an opaque payload to topic with QoS 1.
func (c *Client) Publish(ctx context.Context, topic string, payload []byte) error {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return domain.ErrClosed
	}

	token := c.client.Publish(topic, 1, false, payload)
	select {
	case <-ctx.Done():
		return fmt.Errorf("%w: %v", domain.ErrTimeout, ctx.Err())
	case <-c.ctx.Done():
		return domain.ErrClosed
	case <-token.Done():
		if err := token.Error(); err != nil {
			return fmt.Errorf("mqtt publish: %w", err)
		}
		return nil
	}
}

// Subscribe registers handler for incoming messages on topic with QoS 1.
func (c *Client) Subscribe(ctx context.Context, topic string, handler ports.SignallingHandler) error {
	if handler == nil {
		return fmt.Errorf("%w: nil signalling handler", domain.ErrInvalidInput)
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return domain.ErrClosed
	}
	c.subs[topic] = handler
	c.mu.Unlock()

	token := c.client.Subscribe(topic, 1, func(_ paho.Client, msg paho.Message) {
		handler(c.ctx, ports.SignallingMessage{
			Topic:   msg.Topic(),
			Payload: append([]byte(nil), msg.Payload()...),
		})
	})

	select {
	case <-ctx.Done():
		return fmt.Errorf("%w: %v", domain.ErrTimeout, ctx.Err())
	case <-c.ctx.Done():
		return domain.ErrClosed
	case <-token.Done():
		if err := token.Error(); err != nil {
			return fmt.Errorf("mqtt subscribe: %w", err)
		}
		return nil
	}
}

// Close disconnects the MQTT client and cancels all active handler contexts.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()

	c.cancel()
	c.client.Disconnect(250)
	return nil
}

