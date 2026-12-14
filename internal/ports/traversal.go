package ports

import (
	"context"
	"net"
)

// PacketTransportAgent abstracts P2P PacketConn establishment across both
// native ICE UDP (ice_udp) and browser-compatible WebRTC DataChannels (webrtc_dc).
type PacketTransportAgent interface {
	CreateOffer(ctx context.Context) (offerPayload []byte, err error)
	AcceptOffer(ctx context.Context, remoteOffer []byte) (answerPayload []byte, connCh <-chan net.PacketConn, err error)
	CompleteOffer(ctx context.Context, remoteAnswer []byte) (net.PacketConn, error)
	Close() error
}
