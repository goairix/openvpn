package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/goairix/openvpn/internal/infrastructure/runtime/wstunnel"
)

func runTunnelCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tunnel", flag.ContinueOnError)
	fs.SetOutput(stderr)
	common := bindCommonFlags(fs)
	listenAddr := fs.String("listen", "127.0.0.1:51820", "Local UDP listen address for WireGuard Endpoint")
	remoteURL := fs.String("remote", "", "Explicit gateway WSS URL (e.g. wss://vpn.example.com:443/wg-tunnel); auto-discovered from -server when empty")
	gatewayID := fs.String("gateway", "", "Optional gateway ID when auto-discovering via -server")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	target := strings.TrimSpace(*remoteURL)
	if target == "" {
		client, err := common.loadClient()
		if err != nil {
			fmt.Fprintf(stderr, "error: specify -remote or -server + token: %v\n", err)
			return 2
		}
		var resp struct {
			Gateways []struct {
				ID              string `json:"ID"`
				Name            string `json:"Name"`
				PublicHost      string `json:"PublicHost"`
				WSTunnelEnabled bool   `json:"WSTunnelEnabled"`
				WSTunnelPort    uint16 `json:"WSTunnelPort"`
				WSTunnelPath    string `json:"WSTunnelPath"`
			} `json:"Gateways"`
		}
		if err := client.doJSON(ctx, "GET", "/api/me/gateways", nil, &resp); err != nil {
			fmt.Fprintf(stderr, "error discovering gateway WSTunnel endpoint: %v\n", err)
			return 1
		}
		for _, gw := range resp.Gateways {
			if !gw.WSTunnelEnabled {
				continue
			}
			if *gatewayID != "" && gw.ID != *gatewayID {
				continue
			}
			port := gw.WSTunnelPort
			if port == 0 {
				port = 443
			}
			path := gw.WSTunnelPath
			if path == "" {
				path = "/wg-tunnel"
			}
			target = fmt.Sprintf("wss://%s%s", net.JoinHostPort(gw.PublicHost, strconv.Itoa(int(port))), path)
			break
		}
		if target == "" {
			fmt.Fprintln(stderr, "error: no enabled gateway with WSTunnel found")
			return 1
		}
	}

	client := &wstunnel.Client{
		RemoteURL: target,
		TLSConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: common.insecure,
		},
	}
	err := client.ProxyUDP(ctx, *listenAddr, func(actual string) {
		fmt.Fprintf(stdout, "WireGuard-over-TLS relay listening on udp://%s -> %s\n", actual, target)
		fmt.Fprintf(stdout, "Point your WireGuard client Endpoint to %s\n", actual)
	})
	if err != nil {
		fmt.Fprintf(stderr, "tunnel error: %v\n", err)
		return 1
	}
	return 0
}
