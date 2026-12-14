package application

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"network/internal/domain"
	"network/internal/domain/mesh"
	"network/internal/domain/session"
	"network/internal/ports"
)

type signalKind string

const (
	signalOffer  signalKind = "OFFER"
	signalAnswer signalKind = "ANSWER"
)

type transportSignalPayload struct {
	Kind     signalKind `json:"kind"`
	SenderID string     `json:"sender_id"`
	Payload  []byte     `json:"payload"`
}

// PeerStatus describes the current runtime state of a peer session.
type PeerStatus struct {
	PeerID    string        `json:"peer_id"`
	OverlayIP string        `json:"overlay_ip"`
	State     session.State `json:"state"`
}

// TransportAgentFactory creates a fresh PacketTransportAgent (ice_udp or webrtc_dc).
type TransportAgentFactory func() (ports.PacketTransportAgent, error)

// MeshOrchestrator bridges encrypted signalling, PacketTransportAgent, and WireGuard UAPI wiring.
type MeshOrchestrator struct {
	localID    string
	namespace  string
	registry   *mesh.Registry
	signalling ports.SignallingBroker
	cipher     ports.SignallingCipher
	overlay    ports.OverlayNetwork
	newAgent   TransportAgentFactory

	mu       sync.Mutex
	sessions map[string]*session.Machine
	agents   map[string]ports.PacketTransportAgent
	pending  map[string]chan transportSignalPayload
	ctx      context.Context
	cancel   context.CancelFunc
}

// NewMeshOrchestrator constructs a MeshOrchestrator with all dependencies injected.
func NewMeshOrchestrator(
	localID string,
	namespace string,
	registry *mesh.Registry,
	signalling ports.SignallingBroker,
	cipher ports.SignallingCipher,
	overlay ports.OverlayNetwork,
	newAgent TransportAgentFactory,
) (*MeshOrchestrator, error) {
	if localID == "" || namespace == "" || registry == nil || signalling == nil || cipher == nil || overlay == nil || newAgent == nil {
		return nil, fmt.Errorf("%w: all orchestrator dependencies are required", domain.ErrInvalidInput)
	}
	return &MeshOrchestrator{
		localID:    localID,
		namespace:  namespace,
		registry:   registry,
		signalling: signalling,
		cipher:     cipher,
		overlay:    overlay,
		newAgent:   newAgent,
		sessions:   make(map[string]*session.Machine),
		agents:     make(map[string]ports.PacketTransportAgent),
		pending:    make(map[string]chan transportSignalPayload),
	}, nil
}

// Start subscribes to the local node's opaque signalling topic and processes incoming offers/answers.
func (o *MeshOrchestrator) Start(ctx context.Context) error {
	o.mu.Lock()
	o.ctx, o.cancel = context.WithCancel(ctx)
	runCtx := o.ctx
	o.mu.Unlock()

	topic := o.cipher.TopicFor(o.namespace, o.localID)
	return o.signalling.Subscribe(runCtx, topic, o.handleSignal)
}

func (o *MeshOrchestrator) handleSignal(ctx context.Context, msg ports.SignallingMessage) {
	pt, err := o.cipher.Open(msg.Topic, msg.Payload)
	if err != nil {
		return
	}
	var sig transportSignalPayload
	if err := json.Unmarshal(pt, &sig); err != nil {
		return
	}

	rec, ok := o.registry.Get(sig.SenderID)
	if !ok {
		return
	}
	if err := o.registry.IsAuthorized(rec.Ed25519PubKey); err != nil {
		return
	}

	switch sig.Kind {
	case signalAnswer:
		o.mu.Lock()
		ch, exists := o.pending[sig.SenderID]
		o.mu.Unlock()
		if exists {
			select {
			case ch <- sig:
			default:
			}
		}
	case signalOffer:
		go o.handleIncomingOffer(ctx, rec, sig)
	}
}

func (o *MeshOrchestrator) handleIncomingOffer(ctx context.Context, rec mesh.TrustRecord, offer transportSignalPayload) {
	sm := o.getOrCreateSession(rec.PeerID)
	if err := sm.Transition(session.StateNegotiating); err != nil {
		return
	}

	agent, err := o.newAgent()
	if err != nil {
		_ = sm.Transition(session.StateClosed)
		return
	}
	o.trackAgent(rec.PeerID, agent)

	ansBytes, pcCh, err := agent.AcceptOffer(ctx, offer.Payload)
	if err != nil {
		_ = sm.Transition(session.StateClosed)
		return
	}

	ans := transportSignalPayload{
		Kind:     signalAnswer,
		SenderID: o.localID,
		Payload:  ansBytes,
	}
	if err := o.sendSignal(ctx, rec, ans); err != nil {
		_ = sm.Transition(session.StateClosed)
		return
	}

	var pc net.PacketConn
	select {
	case pc = <-pcCh:
	case <-ctx.Done():
		_ = sm.Transition(session.StateClosed)
		return
	}
	if pc == nil {
		_ = sm.Transition(session.StateClosed)
		return
	}

	if err := o.attachToOverlay(rec, pc); err != nil {
		_ = pc.Close()
		_ = sm.Transition(session.StateClosed)
		return
	}
	_ = sm.Transition(session.StateConnected)
}

// ConnectPeer initiates an encrypted transport handshake with peerID and attaches the resulting
// net.PacketConn to the OverlayNetwork.
func (o *MeshOrchestrator) ConnectPeer(ctx context.Context, peerID string) error {
	rec, ok := o.registry.Get(peerID)
	if !ok {
		return fmt.Errorf("%w: %s", domain.ErrPeerNotFound, peerID)
	}
	if err := o.registry.IsAuthorized(rec.Ed25519PubKey); err != nil {
		return err
	}

	sm := o.getOrCreateSession(peerID)
	if err := sm.Transition(session.StateNegotiating); err != nil {
		return err
	}

	agent, err := o.newAgent()
	if err != nil {
		_ = sm.Transition(session.StateClosed)
		return err
	}
	o.trackAgent(peerID, agent)

	offerBytes, err := agent.CreateOffer(ctx)
	if err != nil {
		_ = sm.Transition(session.StateClosed)
		return err
	}

	ansCh := make(chan transportSignalPayload, 1)
	o.mu.Lock()
	o.pending[peerID] = ansCh
	o.mu.Unlock()
	defer func() {
		o.mu.Lock()
		delete(o.pending, peerID)
		o.mu.Unlock()
	}()

	offer := transportSignalPayload{
		Kind:     signalOffer,
		SenderID: o.localID,
		Payload:  offerBytes,
	}
	if err := o.sendSignal(ctx, rec, offer); err != nil {
		_ = sm.Transition(session.StateClosed)
		return err
	}

	var ans transportSignalPayload
	select {
	case ans = <-ansCh:
	case <-ctx.Done():
		_ = sm.Transition(session.StateClosed)
		return fmt.Errorf("%w: waiting for transport answer: %v", domain.ErrTimeout, ctx.Err())
	}

	pc, err := agent.CompleteOffer(ctx, ans.Payload)
	if err != nil {
		_ = sm.Transition(session.StateClosed)
		return err
	}

	if err := o.attachToOverlay(rec, pc); err != nil {
		_ = pc.Close()
		_ = sm.Transition(session.StateClosed)
		return err
	}
	return sm.Transition(session.StateConnected)
}

func (o *MeshOrchestrator) sendSignal(ctx context.Context, rec mesh.TrustRecord, payload transportSignalPayload) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal signal: %w", err)
	}
	topic := o.cipher.TopicFor(o.namespace, rec.PeerID)
	env, err := o.cipher.Seal(rec.X25519PubKey, topic, raw)
	if err != nil {
		return err
	}
	return o.signalling.Publish(ctx, topic, env)
}

func (o *MeshOrchestrator) attachToOverlay(rec mesh.TrustRecord, pc net.PacketConn) error {
	prefix, err := netip.ParsePrefix(rec.OverlayIP)
	if err != nil {
		return fmt.Errorf("%w: invalid peer overlay_ip %q: %v", domain.ErrInvalidInput, rec.OverlayIP, err)
	}
	return o.overlay.ConfigurePeer(ports.TunnelPeerConfig{
		PublicKey:           rec.WireGuardPubKey,
		AllowedIPs:          []netip.Prefix{prefix},
		PersistentKeepalive: 25,
	}, pc)
}

func (o *MeshOrchestrator) getOrCreateSession(peerID string) *session.Machine {
	o.mu.Lock()
	defer o.mu.Unlock()
	if sm, ok := o.sessions[peerID]; ok && sm.State() != session.StateClosed {
		return sm
	}
	sm := session.NewMachine(peerID)
	o.sessions[peerID] = sm
	return sm
}

func (o *MeshOrchestrator) trackAgent(peerID string, agent ports.PacketTransportAgent) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if old, ok := o.agents[peerID]; ok {
		_ = old.Close()
	}
	o.agents[peerID] = agent
}

// Status returns a snapshot of all known peer session states.
func (o *MeshOrchestrator) Status() []PeerStatus {
	o.mu.Lock()
	defer o.mu.Unlock()

	records := o.registry.List()
	out := make([]PeerStatus, 0, len(records))
	for _, rec := range records {
		if rec.PeerID == o.localID {
			continue
		}
		state := session.StateDiscovered
		if sm, ok := o.sessions[rec.PeerID]; ok {
			state = sm.State()
		}
		out = append(out, PeerStatus{
			PeerID:    rec.PeerID,
			OverlayIP: rec.OverlayIP,
			State:     state,
		})
	}
	return out
}

// Close shuts down the orchestrator, active transport agents, and sessions.
func (o *MeshOrchestrator) Close() error {
	o.mu.Lock()
	if o.cancel != nil {
		o.cancel()
	}
	for _, ag := range o.agents {
		_ = ag.Close()
	}
	o.agents = make(map[string]ports.PacketTransportAgent)
	for _, sm := range o.sessions {
		_ = sm.Transition(session.StateClosed)
	}
	o.mu.Unlock()
	return nil
}

// WaitConnected polls until peerID reaches StateConnected or ctx expires.
func (o *MeshOrchestrator) WaitConnected(ctx context.Context, peerID string) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		o.mu.Lock()
		sm := o.sessions[peerID]
		o.mu.Unlock()
		if sm != nil && sm.State() == session.StateConnected {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
