//go:build js && wasm

package mqtt

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/url"
	"sync"
	"syscall/js"
	"time"

	paho "github.com/eclipse/paho.mqtt.golang"
)

func configurePlatformTransport(opts *paho.ClientOptions) {
	opts.SetCustomOpenConnectionFn(func(uri *url.URL, _ paho.ClientOptions) (net.Conn, error) {
		return dialBrowserWebSocket(uri.String())
	})
}

type wsNetConn struct {
	ws       js.Value
	rxCh     chan []byte
	errCh    chan error
	buf      bytes.Buffer
	mu       sync.Mutex
	closed   bool
	closedCh chan struct{}
}

func dialBrowserWebSocket(wsURL string) (net.Conn, error) {
	ws := js.Global().Get("WebSocket").New(wsURL, js.ValueOf([]any{"mqtt"}))
	ws.Set("binaryType", "arraybuffer")

	c := &wsNetConn{
		ws:       ws,
		rxCh:     make(chan []byte, 64),
		errCh:    make(chan error, 1),
		closedCh: make(chan struct{}),
	}

	openCh := make(chan struct{})
	var openOnce sync.Once

	onOpen := js.FuncOf(func(_ js.Value, _ []js.Value) any {
		openOnce.Do(func() { close(openCh) })
		return nil
	})
	onErr := js.FuncOf(func(_ js.Value, _ []js.Value) any {
		select {
		case c.errCh <- errors.New("browser websocket error"):
		default:
		}
		_ = c.Close()
		return nil
	})
	onClose := js.FuncOf(func(_ js.Value, _ []js.Value) any {
		_ = c.Close()
		return nil
	})
	onMsg := js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) == 0 {
			return nil
		}
		ab := args[0].Get("data")
		u8 := js.Global().Get("Uint8Array").New(ab)
		data := make([]byte, u8.Get("length").Int())
		js.CopyBytesToGo(data, u8)
		select {
		case c.rxCh <- data:
		case <-c.closedCh:
		}
		return nil
	})

	ws.Set("onopen", onOpen)
	ws.Set("onerror", onErr)
	ws.Set("onclose", onClose)
	ws.Set("onmessage", onMsg)

	select {
	case <-openCh:
		return c, nil
	case err := <-c.errCh:
		return nil, err
	case <-time.After(15 * time.Second):
		_ = c.Close()
		return nil, errors.New("browser websocket connect timeout")
	}
}

func (c *wsNetConn) Read(p []byte) (int, error) {
	if c.buf.Len() > 0 {
		return c.buf.Read(p)
	}
	select {
	case data := <-c.rxCh:
		c.buf.Write(data)
		return c.buf.Read(p)
	case err := <-c.errCh:
		return 0, err
	case <-c.closedCh:
		return 0, io.EOF
	}
}

func (c *wsNetConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	u8 := js.Global().Get("Uint8Array").New(len(p))
	js.CopyBytesToJS(u8, p)
	c.ws.Call("send", u8)
	return len(p), nil
}

func (c *wsNetConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.closedCh)
	c.mu.Unlock()
	c.ws.Call("close")
	return nil
}

func (c *wsNetConn) LocalAddr() net.Addr                { return wsAddr("browser-ws-local") }
func (c *wsNetConn) RemoteAddr() net.Addr               { return wsAddr("browser-ws-remote") }
func (c *wsNetConn) SetDeadline(_ time.Time) error      { return nil }
func (c *wsNetConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *wsNetConn) SetWriteDeadline(_ time.Time) error { return nil }

type wsAddr string

func (a wsAddr) Network() string { return "websocket" }
func (a wsAddr) String() string  { return string(a) }

