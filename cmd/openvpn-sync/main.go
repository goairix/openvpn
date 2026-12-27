// Command openvpn-sync is a lightweight cross-platform CLI that synchronizes personal
// OpenVPN (.ovpn) and WireGuard (.conf) profiles and performs authorization + connectivity checks.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch args[0] {
	case "sync":
		return runSyncCmd(ctx, args[1:], stdout, stderr)
	case "status":
		return runStatusCmd(ctx, args[1:], stdout, stderr)
	case "check":
		return runCheckCmd(ctx, args[1:], stdout, stderr)
	case "probe":
		return runProbeCmd(ctx, args[1:], stdout, stderr)
	case "tunnel":
		return runTunnelCmd(ctx, args[1:], stdout, stderr)
	case "connector":
		return runConnectorCmd(ctx, args[1:], stdout, stderr)
	case "forward":
		return runForwardCmd(ctx, args[1:], stdout, stderr)
	case "mcp":
		return runMCPCmd(ctx, args[1:], stdout, stderr)
	case "upgrade":
		return runUpgradeCmd(ctx, args[1:], stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintln(stdout, buildinfo.FormatLine("openvpn-sync"))
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: openvpn-sync <sync|status|check|probe|tunnel|connector|forward|mcp|upgrade|version> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  sync       Sync OpenVPN (.ovpn) and/or WireGuard (.conf) configs (auto-renewing expiring certs & drifted WG routes)")
	fmt.Fprintln(w, "  status     Inspect authorized resources, device certificate expiry, WireGuard route status, and Step-Up state")
	fmt.Fprintln(w, "  check      Verify resource authorization and live TCP/UDP reachability for a target IPv4/IPv6 host")
	fmt.Fprintln(w, "  probe      Concurrently benchmark registered gateways for latency, reachability, and recommended MTU")
	fmt.Fprintln(w, "  tunnel     Run a local WireGuard-over-TLS (WSS 443) UDP relay for UDP-blocked networks")
	fmt.Fprintln(w, "  connector  Run an outbound HTTPS 443 reverse tunnel agent for zero-public-IP internal services")
	fmt.Fprintln(w, "  forward    Forward a local TCP port to an authorized L4 reverse tunnel service over HTTPS 443")
	fmt.Fprintln(w, "  mcp        Run a stdio MCP (Model Context Protocol) server for AI-assisted VPN diagnostics and governance")
	fmt.Fprintln(w, "  upgrade    Self-update openvpn-sync (and optionally vpn-ops SKILL.md) with SHA-256 verification")
	fmt.Fprintln(w, "  version    Print CLI version")
}

type commonFlags struct {
	server    string
	tokenFile string
	insecure  bool
	timeout   time.Duration
}

func bindCommonFlags(fs *flag.FlagSet) *commonFlags {
	c := &commonFlags{}
	fs.StringVar(&c.server, "server", os.Getenv("OPENVPN_SYNC_SERVER"), "Management server base URL (or OPENVPN_SYNC_SERVER)")
	fs.StringVar(&c.tokenFile, "token-file", os.Getenv("OPENVPN_SYNC_TOKEN_FILE"), "Path to file containing personal sync token (or OPENVPN_SYNC_TOKEN env)")
	fs.BoolVar(&c.insecure, "insecure", false, "Skip TLS verification (self-signed dev/test servers only)")
	fs.DurationVar(&c.timeout, "timeout", 15*time.Second, "HTTP request timeout")
	return c
}

func (c *commonFlags) loadClient() (*apiClient, error) {
	server := strings.TrimRight(strings.TrimSpace(c.server), "/")
	if server == "" {
		return nil, fmt.Errorf("-server (or OPENVPN_SYNC_SERVER) is required")
	}
	token := strings.TrimSpace(os.Getenv("OPENVPN_SYNC_TOKEN"))
	if c.tokenFile != "" {
		raw, err := os.ReadFile(c.tokenFile)
		if err != nil {
			return nil, fmt.Errorf("read -token-file: %w", err)
		}
		token = strings.TrimSpace(string(raw))
	}
	if token == "" {
		return nil, fmt.Errorf("sync token required via -token-file or OPENVPN_SYNC_TOKEN")
	}
	return newAPIClient(server, token, c.insecure, c.timeout), nil
}
