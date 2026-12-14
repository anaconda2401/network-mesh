//go:build !js

package wireguard

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"

	"network/internal/ports"
)

// ForwardTCP exposes a local loopback TCP listener that forwards connections over the
// userspace WireGuard tunnel to targetAddr (e.g. "100.64.0.2:8080").
func ForwardTCP(ctx context.Context, tunnel ports.OverlayNetwork, localAddr, targetAddr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", localAddr)
	if err != nil {
		return nil, err
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	go func() {
		for {
			src, err := ln.Accept()
			if err != nil {
				return
			}
			go pipeConn(ctx, tunnel, src, targetAddr)
		}
	}()

	return ln, nil
}

func pipeConn(ctx context.Context, tunnel ports.OverlayNetwork, src net.Conn, targetAddr string) {
	defer src.Close()
	dst, err := tunnel.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return
	}
	defer dst.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(src, dst)
	}()
	wg.Wait()
}

// ListenSOCKS5 starts a local SOCKS5 proxy (no-auth CONNECT) that routes TCP traffic
// through the userspace OverlayNetwork so browsers and CLI tools can reach 100.64.0.x:<port>.
func ListenSOCKS5(ctx context.Context, tunnel ports.OverlayNetwork, localAddr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", localAddr)
	if err != nil {
		return nil, err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSOCKS5(ctx, tunnel, c)
		}
	}()
	return ln, nil
}

func handleSOCKS5(ctx context.Context, tunnel ports.OverlayNetwork, src net.Conn) {
	defer src.Close()

	var hdr [2]byte
	if _, err := io.ReadFull(src, hdr[:]); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(src, methods); err != nil {
		return
	}
	// Reply: version 5, no-auth (0x00)
	if _, err := src.Write([]byte{5, 0}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(src, req[:]); err != nil || req[0] != 5 || req[1] != 1 {
		return
	}

	var host string
	switch req[3] {
	case 1: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(src, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 3: // Domain
		var l [1]byte
		if _, err := io.ReadFull(src, l[:]); err != nil {
			return
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(src, dom); err != nil {
			return
		}
		host = string(dom)
	case 4: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(src, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(src, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	dst, err := tunnel.DialContext(ctx, "tcp", target)
	if err != nil {
		_, _ = src.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer dst.Close()

	_, _ = src.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(src, dst)
	}()
	wg.Wait()
}

