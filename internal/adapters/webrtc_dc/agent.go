package webrtc_dc

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/pion/webrtc/v4"

	"network/internal/domain"
	"network/internal/ports"
)

// Config configures the WebRTC DataChannel PacketTransportAgent (native + js/wasm).
type Config struct {
	STUNServers []string
	TURNServers []TURNServerConfig
}

// TURNServerConfig holds optional TURN credentials.
type TURNServerConfig struct {
	URL      string
	Username string
	Password string
}

// Agent wraps pion/webrtc/v4 PeerConnection + unordered/unreliable DataChannel as a net.PacketConn.
type Agent struct {
	cfg    Config
	pc     *webrtc.PeerConnection
	openCh chan net.PacketConn
	mu     sync.Mutex
	closed bool
}

// NewAgent initializes a WebRTC DataChannel transport agent.
func NewAgent(cfg Config) (*Agent, error) {
	var iceServers []webrtc.ICEServer
	if len(cfg.STUNServers) > 0 {
		iceServers = append(iceServers, webrtc.ICEServer{URLs: cfg.STUNServers})
	}
	for _, t := range cfg.TURNServers {
		iceServers = append(iceServers, webrtc.ICEServer{
			URLs:           []string{t.URL},
			Username:       t.Username,
			Credential:     t.Password,
			CredentialType: webrtc.ICECredentialTypePassword,
		})
	}

	pc, err := webrtc.NewPeerConnection(webrtc.Configuration{
		ICEServers: iceServers,
	})
	if err != nil {
		return nil, fmt.Errorf("create webrtc peer connection: %w", err)
	}
	return &Agent{
		cfg:    cfg,
		pc:     pc,
		openCh: make(chan net.PacketConn, 1),
	}, nil
}

func (a *Agent) attachDataChannel(dc *webrtc.DataChannel) {
	pconn := newDCPacketConn(dc)
	var once sync.Once
	dc.OnOpen(func() {
		once.Do(func() {
			select {
			case a.openCh <- pconn:
			default:
			}
		})
	})
	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		pconn.push(msg.Data)
	})
	dc.OnClose(func() {
		_ = pconn.Close()
	})
}

func (a *Agent) CreateOffer(ctx context.Context) ([]byte, error) {
	ordered := false
	maxRetransmits := uint16(0)
	dc, err := a.pc.CreateDataChannel("wireguard", &webrtc.DataChannelInit{
		Ordered:        &ordered,
		MaxRetransmits: &maxRetransmits,
	})
	if err != nil {
		return nil, fmt.Errorf("create datachannel: %w", err)
	}
	a.attachDataChannel(dc)

	offer, err := a.pc.CreateOffer(nil)
	if err != nil {
		return nil, fmt.Errorf("create webrtc offer: %w", err)
	}
	gatherDone := webrtc.GatheringCompletePromise(a.pc)
	if err := a.pc.SetLocalDescription(offer); err != nil {
		return nil, fmt.Errorf("set local description: %w", err)
	}

	select {
	case <-gatherDone:
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: webrtc ice gathering: %v", domain.ErrTimeout, ctx.Err())
	}
	return json.Marshal(a.pc.LocalDescription())
}

func (a *Agent) AcceptOffer(ctx context.Context, remoteOffer []byte) ([]byte, <-chan net.PacketConn, error) {
	var offer webrtc.SessionDescription
	if err := json.Unmarshal(remoteOffer, &offer); err != nil {
		return nil, nil, fmt.Errorf("%w: invalid webrtc offer", domain.ErrInvalidInput)
	}

	a.pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		a.attachDataChannel(dc)
	})

	if err := a.pc.SetRemoteDescription(offer); err != nil {
		return nil, nil, fmt.Errorf("set remote description: %w", err)
	}
	answer, err := a.pc.CreateAnswer(nil)
	if err != nil {
		return nil, nil, fmt.Errorf("create webrtc answer: %w", err)
	}
	gatherDone := webrtc.GatheringCompletePromise(a.pc)
	if err := a.pc.SetLocalDescription(answer); err != nil {
		return nil, nil, fmt.Errorf("set local description: %w", err)
	}

	select {
	case <-gatherDone:
	case <-ctx.Done():
		return nil, nil, fmt.Errorf("%w: webrtc ice gathering: %v", domain.ErrTimeout, ctx.Err())
	}

	ansBytes, err := json.Marshal(a.pc.LocalDescription())
	if err != nil {
		return nil, nil, err
	}
	return ansBytes, a.openCh, nil
}

func (a *Agent) CompleteOffer(ctx context.Context, remoteAnswer []byte) (net.PacketConn, error) {
	var answer webrtc.SessionDescription
	if err := json.Unmarshal(remoteAnswer, &answer); err != nil {
		return nil, fmt.Errorf("%w: invalid webrtc answer", domain.ErrInvalidInput)
	}
	if err := a.pc.SetRemoteDescription(answer); err != nil {
		return nil, fmt.Errorf("set remote description: %w", err)
	}

	select {
	case pc := <-a.openCh:
		return pc, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: waiting for datachannel open: %v", domain.ErrTimeout, ctx.Err())
	}
}

func (a *Agent) Close() error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	a.closed = true
	a.mu.Unlock()
	return a.pc.Close()
}

type dcPacketConn struct {
	dc       *webrtc.DataChannel
	rxCh     chan []byte
	mu       sync.Mutex
	closed   bool
	closedCh chan struct{}
}

func newDCPacketConn(dc *webrtc.DataChannel) *dcPacketConn {
	return &dcPacketConn{
		dc:       dc,
		rxCh:     make(chan []byte, 256),
		closedCh: make(chan struct{}),
	}
}

func (p *dcPacketConn) push(data []byte) {
	cp := append([]byte(nil), data...)
	select {
	case p.rxCh <- cp:
	case <-p.closedCh:
	default:
		// Drop oldest on backpressure (unreliable UDP semantics).
	}
}

func (p *dcPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-p.closedCh:
		return 0, nil, net.ErrClosed
	case data := <-p.rxCh:
		n := copy(b, data)
		return n, dcAddr("webrtc-dc-remote"), nil
	}
}

func (p *dcPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if err := p.dc.Send(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *dcPacketConn) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	close(p.closedCh)
	p.mu.Unlock()
	return p.dc.Close()
}

func (p *dcPacketConn) LocalAddr() net.Addr                { return dcAddr("webrtc-dc-local") }
func (p *dcPacketConn) SetDeadline(_ time.Time) error      { return nil }
func (p *dcPacketConn) SetReadDeadline(_ time.Time) error  { return nil }
func (p *dcPacketConn) SetWriteDeadline(_ time.Time) error { return nil }

type dcAddr string

func (a dcAddr) Network() string { return "webrtc-dc" }
func (a dcAddr) String() string  { return string(a) }

var _ ports.PacketTransportAgent = (*Agent)(nil)

