package session_test

import (
	"errors"
	"testing"

	"network/internal/domain"
	"network/internal/domain/session"
)

func TestSessionLifecycleTransitions(t *testing.T) {
	sm := session.NewMachine("peer-1")
	if sm.State() != session.StateDiscovered {
		t.Fatalf("expected DISCOVERED, got %s", sm.State())
	}

	// Invalid direct jump DISCOVERED -> CONNECTED
	if err := sm.Transition(session.StateConnected); !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition, got %v", err)
	}

	if err := sm.Transition(session.StateNegotiating); err != nil {
		t.Fatalf("DISCOVERED -> NEGOTIATING failed: %v", err)
	}
	if err := sm.Transition(session.StateConnected); err != nil {
		t.Fatalf("NEGOTIATING -> CONNECTED failed: %v", err)
	}
	if err := sm.Transition(session.StateClosed); err != nil {
		t.Fatalf("CONNECTED -> CLOSED failed: %v", err)
	}
	if err := sm.Transition(session.StateNegotiating); !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition from CLOSED, got %v", err)
	}
}

