package ports

import (
	"context"
	"net"
	"net/netip"
)

// TunnelPeerConfig defines a peer attached to the overlay network.
type TunnelPeerConfig struct {
	PublicKey           []byte
	AllowedIPs          []netip.Prefix
	PersistentKeepalive int
}

// OverlayNetwork abstracts the userspace overlay tunnel and its dial/listen capabilities.
type OverlayNetwork interface {
	ConfigurePeer(peer TunnelPeerConfig, conn net.PacketConn) error
	RemovePeer(publicKey []byte) error
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	ListenTCP(addr *net.TCPAddr) (net.Listener, error)
	Close() error
}
