package wstunnel

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestWSTunnelEndToEndUDPEchoAndProbeResistance(t *testing.T) {
	// 1. Mock local WireGuard UDP echo server.
	wgUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock wg udp: %v", err)
	}
	defer wgUDP.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := wgUDP.ReadFromUDP(buf)
			if err != nil {
				return
			}
			reply := append([]byte("wg-echo:"), buf[:n]...)
			_, _ = wgUDP.WriteToUDP(reply, addr)
		}
	}()

	// 2. Start WSTunnel TLS server on ephemeral port.
	srv := NewServer(t.TempDir())
	srv.bindAddr = "127.0.0.1"
	if err := srv.Start(0, "/wg-stealth", wgUDP.LocalAddr().String(), "127.0.0.1"); err != nil {
		t.Fatalf("start wstunnel server: %v", err)
	}
	defer srv.Close()

	// 3. Active HTTP probe on wrong path or without WebSocket headers must get 404 Not Found.
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := httpClient.Get("https://" + srv.Addr() + "/wg-stealth")
	if err != nil {
		t.Fatalf("probe GET failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on plain HTTPS probe, got %d", resp.StatusCode)
	}

	// 4. Start WSTunnel local UDP client proxy.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := &Client{
		RemoteURL: "wss://" + srv.Addr() + "/wg-stealth",
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	}
	readyCh := make(chan string, 1)
	go func() {
		_ = client.ProxyUDP(ctx, "127.0.0.1:0", func(actual string) {
			readyCh <- actual
		})
	}()
	localUDPAddr := <-readyCh

	// 5. Send a UDP datagram to local proxy and verify full round-trip through TLS WebSocket -> mock WG -> back.
	peer, err := net.Dial("udp", localUDPAddr)
	if err != nil {
		t.Fatalf("dial local udp proxy: %v", err)
	}
	defer peer.Close()

	// Give the client session a tiny moment to complete handshake, retrying briefly.
	var got string
	buf := make([]byte, 2048)
	for attempt := 0; attempt < 5; attempt++ {
		if _, err := peer.Write([]byte("hello-wireguard-over-tls")); err != nil {
			t.Fatalf("write udp: %v", err)
		}
		_ = peer.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := peer.Read(buf)
		if err == nil {
			got = string(buf[:n])
			break
		}
	}
	if got != "wg-echo:hello-wireguard-over-tls" {
		t.Fatalf("expected echoed datagram, got %q", got)
	}
}
