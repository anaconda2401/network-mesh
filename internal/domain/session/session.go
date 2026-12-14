package session

import (
	"fmt"
	"sync"

	"network/internal/domain"
)

// State represents the connection lifecycle of a peer session.
type State string

const (
	StateDiscovered  State = "DISCOVERED"
	StateNegotiating State = "NEGOTIATING"
	StateConnected   State = "CONNECTED"
	StateClosed      State = "CLOSED"
)

var validTransitions = map[State]map[State]bool{
	StateDiscovered: {
		StateNegotiating: true,
		StateClosed:      true,
	},
	StateNegotiating: {
		StateConnected: true,
		StateClosed:    true,
	},
	StateConnected: {
		StateClosed: true,
	},
	StateClosed: {},
}

// Machine enforces deterministic peer connection state transitions.
type Machine struct {
	mu     sync.RWMutex
	peerID string
	state  State
}

// NewMachine initializes a session state machine in StateDiscovered.
func NewMachine(peerID string) *Machine {
	return &Machine{
		peerID: peerID,
		state:  StateDiscovered,
	}
}

// State returns the current session state.
func (m *Machine) State() State {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state
}

// PeerID returns the peer identifier associated with this session.
func (m *Machine) PeerID() string {
	return m.peerID
}

// Transition attempts to move the session from its current state to next.
func (m *Machine) Transition(next State) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	allowed := validTransitions[m.state]
	if !allowed[next] {
		return fmt.Errorf("%w: %s -> %s", domain.ErrInvalidTransition, m.state, next)
	}
	m.state = next
	return nil
}

