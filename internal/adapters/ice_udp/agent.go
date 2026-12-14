//go:build !js

package ice_udp

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"time"

	pionice "github.com/pion/ice/v4"
	"github.com/pion/stun/v4"

	"network/internal/domain"
	"network/internal/ports"
)

// Config configures the native pion/ice UDP NAT traversal adapter.
type Config struct {
	STUNServers     []string
	TURNServers     []TURNServerConfig
	IncludeLoopback bool
	NetworkTypes    []pionice.NetworkType
}

// TURNServerConfig holds optional TURN relay credentials.
type TURNServerConfig struct {
	URL      string
	Username string
	Password string
}

type iceSignal struct {
	Ufrag      string   `json:"ufrag"`
	Pwd        string   `json:"pwd"`
	Candidates []string `json:"candidates"`
}

// Agent wraps github.com/pion/ice/v4.Agent and implements ports.PacketTransportAgent.
type Agent struct {
	agent  *pionice.Agent
	mu     sync.Mutex
	closed bool
}

// NewAgent initializes a native ICE UDP agent prioritizing LAN host candidates.
func NewAgent(cfg Config) (*Agent, error) {
	var uris []*stun.URI
	for _, raw := range cfg.STUNServers {
		u, err := stun.ParseURI(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid STUN URI %q: %v", domain.ErrInvalidInput, raw, err)
		}
		uris = append(uris, u)
	}
	for _, t := range cfg.TURNServers {
		u, err := stun.ParseURI(t.URL)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid TURN URI %q: %v", domain.ErrInvalidInput, t.URL, err)
		}
		u.Username = t.Username
		u.Password = t.Password
		uris = append(uris, u)
	}

	opts := []pionice.AgentOption{
		pionice.WithUrls(uris),
		pionice.WithCandidateTypes([]pionice.CandidateType{
			pionice.CandidateTypeHost,
			pionice.CandidateTypeServerReflexive,
			pionice.CandidateTypeRelay,
		}),
	}
	if cfg.IncludeLoopback {
		opts = append(opts, pionice.WithIncludeLoopback())
	}
	if len(cfg.NetworkTypes) > 0 {
		opts = append(opts, pionice.WithNetworkTypes(cfg.NetworkTypes))
	} else {
		opts = append(opts, pionice.WithNetworkTypes([]pionice.NetworkType{
			pionice.NetworkTypeUDP4,
			pionice.NetworkTypeUDP6,
		}))
	}

	ag, err := pionice.NewAgentWithOptions(opts...)
	if err != nil {
		return nil, fmt.Errorf("create ice agent: %w", err)
	}
	return &Agent{agent: ag}, nil
}

func (a *Agent) gatherAll(ctx context.Context) (iceSignal, error) {
	ufrag, pwd, err := a.agent.GetLocalUserCredentials()
	if err != nil {
		return iceSignal{}, err
	}

	done := make(chan struct{})
	var once sync.Once
	var mu sync.Mutex
	var cands []string

	if err := a.agent.OnCandidate(func(c pionice.Candidate) {
		if c == nil {
			once.Do(func() { close(done) })
			return
		}
		mu.Lock()
		cands = append(cands, c.Marshal())
		mu.Unlock()
	}); err != nil {
		return iceSignal{}, err
	}

	if err := a.agent.GatherCandidates(); err != nil {
		return iceSignal{}, err
	}

	select {
	case <-done:
	case <-ctx.Done():
		return iceSignal{}, fmt.Errorf("%w: %v", domain.ErrTimeout, ctx.Err())
	}

	mu.Lock()
	out := iceSignal{Ufrag: ufrag, Pwd: pwd, Candidates: cands}
	mu.Unlock()
	return out, nil
}

func (a *Agent) CreateOffer(ctx context.Context) ([]byte, error) {
	sig, err := a.gatherAll(ctx)
	if err != nil {
		return nil, err
	}
	return json.Marshal(sig)
}

func (a *Agent) AcceptOffer(ctx context.Context, remoteOffer []byte) ([]byte, <-chan net.PacketConn, error) {
	var remote iceSignal
	if err := json.Unmarshal(remoteOffer, &remote); err != nil {
		return nil, nil, fmt.Errorf("%w: invalid ice offer", domain.ErrInvalidInput)
	}

	localSig, err := a.gatherAll(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, rc := range remote.Candidates {
		if c, err := pionice.UnmarshalCandidate(rc); err == nil {
			_ = a.agent.AddRemoteCandidate(c)
		}
	}

	ansBytes, err := json.Marshal(localSig)
	if err != nil {
		return nil, nil, err
	}

	ch := make(chan net.PacketConn, 1)
	go func() {
		defer close(ch)
		conn, err := a.agent.Accept(ctx, remote.Ufrag, remote.Pwd)
		if err != nil {
			return
		}
		ch <- &packetConnAdapter{conn: conn}
	}()
	return ansBytes, ch, nil
}

func (a *Agent) CompleteOffer(ctx context.Context, remoteAnswer []byte) (net.PacketConn, error) {
	var remote iceSignal
	if err := json.Unmarshal(remoteAnswer, &remote); err != nil {
		return nil, fmt.Errorf("%w: invalid ice answer", domain.ErrInvalidInput)
	}
	for _, rc := range remote.Candidates {
		if c, err := pionice.UnmarshalCandidate(rc); err == nil {
			_ = a.agent.AddRemoteCandidate(c)
		}
	}
	conn, err := a.agent.Dial(ctx, remote.Ufrag, remote.Pwd)
	if err != nil {
		return nil, fmt.Errorf("ice dial: %w", err)
	}
	return &packetConnAdapter{conn: conn}, nil
}

func (a *Agent) Close() error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	a.closed = true
	a.mu.Unlock()
	return a.agent.Close()
}

type packetConnAdapter struct {
	conn *pionice.Conn
}

func (p *packetConnAdapter) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.conn.Read(b)
	return n, p.conn.RemoteAddr(), err
}

func (p *packetConnAdapter) WriteTo(b []byte, _ net.Addr) (int, error) { return p.conn.Write(b) }
func (p *packetConnAdapter) Close() error                       { return p.conn.Close() }
func (p *packetConnAdapter) LocalAddr() net.Addr                { return p.conn.LocalAddr() }
func (p *packetConnAdapter) SetDeadline(t time.Time) error      { return p.conn.SetDeadline(t) }
func (p *packetConnAdapter) SetReadDeadline(t time.Time) error  { return p.conn.SetReadDeadline(t) }
func (p *packetConnAdapter) SetWriteDeadline(t time.Time) error { return p.conn.SetWriteDeadline(t) }

var _ ports.PacketTransportAgent = (*Agent)(nil)

