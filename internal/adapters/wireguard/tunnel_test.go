package wireguard_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"network/internal/adapters/ice_udp"
	"network/internal/adapters/wireguard"
	"network/internal/ports"
)

func TestTwoPeersWireGuardHTTPoverICEPacketConn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Generate X25519/Curve25519 keys for WireGuard peers
	priv1, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key 1: %v", err)
	}
	priv2, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key 2: %v", err)
	}

	// 2. Establish ICE PacketConns between two local agents
	a1, err := ice_udp.NewAgent(ice_udp.Config{IncludeLoopback: true})
	if err != nil {
		t.Fatalf("NewAgent 1: %v", err)
	}
	defer a1.Close()

	a2, err := ice_udp.NewAgent(ice_udp.Config{IncludeLoopback: true})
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
	pc2 := <-pc2Ch
	if pc2 == nil {
		t.Fatal("expected non-nil pc2")
	}

	// 3. Spin up two userspace WireGuard + netstack tunnels
	ip1 := netip.MustParseAddr("10.66.0.1")
	ip2 := netip.MustParseAddr("10.66.0.2")

	tun1, err := wireguard.NewTunnel(wireguard.TunnelConfig{
		PrivateKey:   priv1.Bytes(),
		LocalAddress: ip1,
		MTU:          1420,
	})
	if err != nil {
		t.Fatalf("NewTunnel 1: %v", err)
	}
	defer tun1.Close()

	tun2, err := wireguard.NewTunnel(wireguard.TunnelConfig{
		PrivateKey:   priv2.Bytes(),
		LocalAddress: ip2,
		MTU:          1420,
	})
	if err != nil {
		t.Fatalf("NewTunnel 2: %v", err)
	}
	defer tun2.Close()

	if err := tun1.ConfigurePeer(ports.TunnelPeerConfig{
		PublicKey:  priv2.PublicKey().Bytes(),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.66.0.2/32")},
	}, pc1); err != nil {
		t.Fatalf("ConfigurePeer 1: %v", err)
	}
	if err := tun2.ConfigurePeer(ports.TunnelPeerConfig{
		PublicKey:  priv1.PublicKey().Bytes(),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.66.0.1/32")},
	}, pc2); err != nil {
		t.Fatalf("ConfigurePeer 2: %v", err)
	}

	// 4. Start an HTTP server inside Peer 2's netstack
	ln, err := tun2.ListenTCP(&net.TCPAddr{IP: ip2.AsSlice(), Port: 8080})
	if err != nil {
		t.Fatalf("ListenTCP on tun2: %v", err)
	}
	defer ln.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("hello-over-lapis-wireguard-ice"))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// 5. Also test local TCP port forwarder on Peer 1
	fwdLn, err := wireguard.ForwardTCP(ctx, tun1, "127.0.0.1:0", "10.66.0.2:8080")
	if err != nil {
		t.Fatalf("ForwardTCP: %v", err)
	}
	defer fwdLn.Close()

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + fwdLn.Addr().String() + "/")
	if err != nil {
		t.Fatalf("HTTP GET via WireGuard+ICE forwarder: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "hello-over-lapis-wireguard-ice" {
		t.Fatalf("unexpected HTTP response: %q", body)
	}
}

