package webrtc_dc_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"network/internal/adapters/webrtc_dc"
)

func TestWebRTCDataChannelPacketConnEcho(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	a1, err := webrtc_dc.NewAgent(webrtc_dc.Config{})
	if err != nil {
		t.Fatalf("NewAgent 1: %v", err)
	}
	defer a1.Close()

	a2, err := webrtc_dc.NewAgent(webrtc_dc.Config{})
	if err != nil {
		t.Fatalf("NewAgent 2: %v", err)
	}
	defer a2.Close()

	offer, err := a1.CreateOffer(ctx)
	if err != nil {
		t.Fatalf("CreateOffer: %v", err)
	}
	ans, pc2Ch, err := a2.AcceptOffer(ctx, offer)
	if err != nil {
		t.Fatalf("AcceptOffer: %v", err)
	}
	pc1, err := a1.CompleteOffer(ctx, ans)
	if err != nil {
		t.Fatalf("CompleteOffer: %v", err)
	}
	defer pc1.Close()

	var pc2 = <-pc2Ch
	if pc2 == nil {
		t.Fatal("expected non-nil pc2")
	}
	defer pc2.Close()

	want := []byte("webrtc-dc-wireguard-frame")
	if _, err := pc1.WriteTo(want, nil); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 1500)
	n, _, err := pc2.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("got %q want %q", buf[:n], want)
	}
}

