package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/revtunnel"
)

func runConnectorCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("connector", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", os.Getenv("OPENVPN_SYNC_SERVER"), "Management server base URL (e.g. https://vpn.example.com)")
	tokenFile := fs.String("token-file", os.Getenv("OPENVPN_CONNECTOR_TOKEN_FILE"), "Path to file containing gax_cn_* connector token (or OPENVPN_CONNECTOR_TOKEN env)")
	insecure := fs.Bool("insecure", false, "Skip TLS verification (self-signed dev/test servers only)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	base := strings.TrimRight(strings.TrimSpace(*server), "/")
	if base == "" {
		fmt.Fprintln(stderr, "connector error: -server (or OPENVPN_SYNC_SERVER) is required")
		return 2
	}
	token := strings.TrimSpace(os.Getenv("OPENVPN_CONNECTOR_TOKEN"))
	if strings.TrimSpace(*tokenFile) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(*tokenFile))
		if err != nil {
			fmt.Fprintf(stderr, "connector error: read -token-file: %v\n", err)
			return 1
		}
		token = strings.TrimSpace(string(raw))
	}
	if !strings.HasPrefix(token, "gax_cn_") {
		fmt.Fprintln(stderr, "connector error: valid gax_cn_* token required via -token-file or OPENVPN_CONNECTOR_TOKEN")
		return 2
	}

	wsURL := httpToWSURL(base) + "/api/edge/connector/connect"
	fmt.Fprintf(stdout, "starting outbound edge connector -> %s\n", wsURL)
	agent := revtunnel.NewAgent(revtunnel.AgentConfig{
		WSURL:           wsURL,
		Token:           token,
		Version:         buildinfo.Version,
		InsecureSkipTLS: *insecure,
	})
	if err := agent.Run(ctx); err != nil && ctx.Err() == nil {
		fmt.Fprintf(stderr, "connector error: %v\n", err)
		return 1
	}
	return 0
}

func httpToWSURL(base string) string {
	lower := strings.ToLower(base)
	switch {
	case strings.HasPrefix(lower, "https://"):
		return "wss://" + base[len("https://"):]
	case strings.HasPrefix(lower, "http://"):
		return "ws://" + base[len("http://"):]
	default:
		return base
	}
}
