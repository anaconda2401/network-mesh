package wireguard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
)

type inboundPacket struct {
	data []byte
	ep   conn.Endpoint
}

// peerEndpoint implements conn.Endpoint with a deterministic synthetic netip.AddrPort.
type peerEndpoint struct {
	addrPort netip.AddrPort
	rawBytes []byte
}

func newPeerEndpoint(ap netip.AddrPort) *peerEndpoint {
	b, _ := ap.MarshalBinary()
	return &peerEndpoint{
		addrPort: ap,
		rawBytes: b,
	}
}

func (e *peerEndpoint) ClearSrc()           {}
func (e *peerEndpoint) SrcToString() string { return "" }
func (e *peerEndpoint) DstToString() string { return e.addrPort.String() }
func (e *peerEndpoint) DstToBytes() []byte  { return e.rawBytes }
func (e *peerEndpoint) DstIP() netip.Addr   { return e.addrPort.Addr() }
func (e *peerEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

var _ conn.Endpoint = (*peerEndpoint)(nil)

type attachedPeer struct {
	ep     *peerEndpoint
	conn   net.PacketConn
	cancel chan struct{}
}

// packetBind implements wireguard-go's conn.Bind by multiplexing frames over
// ICE-negotiated net.PacketConn instances.
type packetBind struct {
	mu       sync.RWMutex
	peers    map[string]*attachedPeer // key: endpoint DstToString()
	byKey    map[string]string        // key: peerKeyHex -> endpoint DstToString()
	nextID   atomic.Uint32
	rxCh     chan inboundPacket
	closed   bool
	closedCh chan struct{}
}

func newPacketBind() *packetBind {
	return &packetBind{
		peers:    make(map[string]*attachedPeer),
		byKey:    make(map[string]string),
		rxCh:     make(chan inboundPacket, 256),
		closedCh: make(chan struct{}),
	}
}

func (b *packetBind) Open(_ uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	if b.closed {
		b.closed = false
		b.closedCh = make(chan struct{})
	}
	b.mu.Unlock()

	fn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-b.closedCh:
			return 0, net.ErrClosed
		case pkt, ok := <-b.rxCh:
			if !ok {
				return 0, net.ErrClosed
			}
			n := copy(packets[0], pkt.data)
			sizes[0] = n
			eps[0] = pkt.ep
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{fn}, 51820, nil
}

func (b *packetBind) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	close(b.closedCh)
	for _, p := range b.peers {
		close(p.cancel)
		_ = p.conn.Close()
	}
	b.peers = make(map[string]*attachedPeer)
	b.byKey = make(map[string]string)
	b.mu.Unlock()
	return nil
}

func (b *packetBind) SetMark(_ uint32) error { return nil }
func (b *packetBind) BatchSize() int         { return 1 }

func (b *packetBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if ep == nil {
		return errors.New("nil endpoint")
	}
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return net.ErrClosed
	}
	p, ok := b.peers[ep.DstToString()]
	b.mu.RUnlock()
	if !ok {
		return fmt.Errorf("unknown peer endpoint %s", ep.DstToString())
	}

	for _, buf := range bufs {
		if _, err := p.conn.WriteTo(buf, nil); err != nil {
			return err
		}
	}
	return nil
}

func (b *packetBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	b.mu.RLock()
	p, ok := b.peers[ap.String()]
	b.mu.RUnlock()
	if ok {
		return p.ep, nil
	}
	return newPeerEndpoint(ap), nil
}

// AttachPeer binds a net.PacketConn to a WireGuard peer public key and starts its read loop.
func (b *packetBind) AttachPeer(peerKeyHex string, pc net.PacketConn) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return "", net.ErrClosed
	}

	// Remove previous connection for this peer if present.
	if oldEp, exists := b.byKey[peerKeyHex]; exists {
		if oldPeer, ok := b.peers[oldEp]; ok {
			close(oldPeer.cancel)
			_ = oldPeer.conn.Close()
			delete(b.peers, oldEp)
		}
		delete(b.byKey, peerKeyHex)
	}

	id := b.nextID.Add(1)
	hi := byte((id >> 8) & 0xff)
	lo := byte(id & 0xff)
	ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{169, 254, hi, lo}), 51820)
	ep := newPeerEndpoint(ap)
	epStr := ep.DstToString()

	cancelCh := make(chan struct{})
	apEntry := &attachedPeer{
		ep:     ep,
		conn:   pc,
		cancel: cancelCh,
	}
	b.peers[epStr] = apEntry
	b.byKey[peerKeyHex] = epStr

	go b.readLoop(apEntry)
	return epStr, nil
}

// DetachPeer stops the read loop and closes the PacketConn for peerKeyHex.
func (b *packetBind) DetachPeer(peerKeyHex string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	epStr, ok := b.byKey[peerKeyHex]
	if !ok {
		return
	}
	if p, exists := b.peers[epStr]; exists {
		close(p.cancel)
		_ = p.conn.Close()
		delete(b.peers, epStr)
	}
	delete(b.byKey, peerKeyHex)
}

func (b *packetBind) readLoop(p *attachedPeer) {
	buf := make([]byte, 65535)
	for {
		n, _, err := p.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		select {
		case <-p.cancel:
			return
		case <-b.closedCh:
			return
		case b.rxCh <- inboundPacket{data: pkt, ep: p.ep}:
		}
	}
}

var _ conn.Bind = (*packetBind)(nil)

