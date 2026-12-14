package wireguard

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"network/internal/domain"
	"network/internal/ports"
)

// TunnelConfig configures the userspace WireGuard + netstack tunnel.
type TunnelConfig struct {
	PrivateKey   []byte
	LocalAddress netip.Addr
	DNS          []netip.Addr
	MTU          int
}

// Tunnel implements ports.OverlayNetwork using wireguard-go and gVisor netstack.
type Tunnel struct {
	dev    *device.Device
	tnet   *netstack.Net
	bind   *packetBind
	mu     sync.Mutex
	closed bool
}

// NewTunnel creates and starts a userspace WireGuard device bound to netstack.
func NewTunnel(cfg TunnelConfig) (*Tunnel, error) {
	if len(cfg.PrivateKey) != 32 {
		return nil, fmt.Errorf("%w: wireguard private key must be 32 bytes", domain.ErrInvalidInput)
	}
	if !cfg.LocalAddress.IsValid() {
		return nil, fmt.Errorf("%w: invalid local overlay address", domain.ErrInvalidInput)
	}
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = 1420
	}

	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{cfg.LocalAddress}, cfg.DNS, mtu)
	if err != nil {
		return nil, fmt.Errorf("create netstack tun: %w", err)
	}

	bind := newPacketBind()
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))

	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\n", hex.EncodeToString(cfg.PrivateKey))); err != nil {
		dev.Close()
		_ = bind.Close()
		return nil, fmt.Errorf("configure wireguard private key: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		_ = bind.Close()
		return nil, fmt.Errorf("bring wireguard device up: %w", err)
	}

	return &Tunnel{
		dev:  dev,
		tnet: tnet,
		bind: bind,
	}, nil
}

// ConfigurePeer attaches conn to the WireGuard bind and registers the peer via IpcSet.
func (t *Tunnel) ConfigurePeer(peer ports.TunnelPeerConfig, pc net.PacketConn) error {
	if len(peer.PublicKey) != 32 {
		return fmt.Errorf("%w: peer wireguard public key must be 32 bytes", domain.ErrInvalidInput)
	}
	if pc == nil {
		return fmt.Errorf("%w: nil PacketConn", domain.ErrInvalidInput)
	}

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return domain.ErrClosed
	}
	t.mu.Unlock()

	pubHex := hex.EncodeToString(peer.PublicKey)
	epStr, err := t.bind.AttachPeer(pubHex, pc)
	if err != nil {
		return fmt.Errorf("attach peer to wireguard bind: %w", err)
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "public_key=%s\n", pubHex)
	fmt.Fprintf(&sb, "endpoint=%s\n", epStr)
	sb.WriteString("replace_allowed_ips=true\n")
	for _, p := range peer.AllowedIPs {
		fmt.Fprintf(&sb, "allowed_ip=%s\n", p.String())
	}
	if peer.PersistentKeepalive > 0 {
		fmt.Fprintf(&sb, "persistent_keepalive_interval=%d\n", peer.PersistentKeepalive)
	}

	if err := t.dev.IpcSet(sb.String()); err != nil {
		t.bind.DetachPeer(pubHex)
		return fmt.Errorf("wireguard IpcSet peer: %w", err)
	}
	return nil
}

// RemovePeer removes a peer from WireGuard and detaches its PacketConn.
func (t *Tunnel) RemovePeer(publicKey []byte) error {
	if len(publicKey) != 32 {
		return fmt.Errorf("%w: peer wireguard public key must be 32 bytes", domain.ErrInvalidInput)
	}
	pubHex := hex.EncodeToString(publicKey)
	t.bind.DetachPeer(pubHex)
	if err := t.dev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", pubHex)); err != nil {
		return fmt.Errorf("wireguard remove peer: %w", err)
	}
	return nil
}

// DialContext dials an address inside the userspace WireGuard netstack.
func (t *Tunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return t.tnet.DialContext(ctx, network, address)
}

// ListenTCP listens on a TCP address inside the userspace WireGuard netstack.
func (t *Tunnel) ListenTCP(addr *net.TCPAddr) (net.Listener, error) {
	return t.tnet.ListenTCP(addr)
}

// Close shuts down the WireGuard device and underlying PacketConn bindings.
func (t *Tunnel) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	t.mu.Unlock()

	t.dev.Close()
	return t.bind.Close()
}

var _ ports.OverlayNetwork = (*Tunnel)(nil)

