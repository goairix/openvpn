package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo"
	gatewayruntime "github.com/goairix/openvpn/internal/infrastructure/runtime/coordinator"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

// wireGuardInterface is the main WireGuard interface in the gateway firewall.
const wireGuardInterface = "wg-vpn"

const usage = "usage: openvpn-gateway serve [--mtls-listen ADDR --mtls-ca FILE --mtls-cert FILE --mtls-key FILE] [--edge-listen ADDR] [--gateway-id ID] IFACE SOCKET INSTANCE_DIR PUBLIC_HOST | bootstrap IFACE | learn-address CCD_DIR OP ADDR [CN] | version"

func main() {
	log.SetOutput(io.MultiWriter(os.Stderr, gatewayruntime.GatewayLogBuffer()))
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "version", "-version", "--version":
		fmt.Println(buildinfo.FormatLine("openvpn-gateway"))
		return nil
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		mtlsCfg := gateway.MTLSConfig{
			ListenAddr:      strings.TrimSpace(os.Getenv("GW_MTLS_LISTEN")),
			CAFile:          strings.TrimSpace(os.Getenv("GW_MTLS_CA")),
			CertFile:        strings.TrimSpace(os.Getenv("GW_MTLS_CERT")),
			KeyFile:         strings.TrimSpace(os.Getenv("GW_MTLS_KEY")),
			AllowedClientCN: strings.TrimSpace(os.Getenv("GW_MTLS_CLIENT_CN")),
		}
		fs.StringVar(&mtlsCfg.ListenAddr, "mtls-listen", mtlsCfg.ListenAddr, "optional TLS 1.3 mTLS listen address (e.g. 0.0.0.0:9443)")
		fs.StringVar(&mtlsCfg.CAFile, "mtls-ca", mtlsCfg.CAFile, "management-plane CA certificate PEM path")
		fs.StringVar(&mtlsCfg.CertFile, "mtls-cert", mtlsCfg.CertFile, "gateway mTLS server certificate PEM path")
		fs.StringVar(&mtlsCfg.KeyFile, "mtls-key", mtlsCfg.KeyFile, "gateway mTLS server private key PEM path")
		fs.StringVar(&mtlsCfg.AllowedClientCN, "mtls-client-cn", mtlsCfg.AllowedClientCN, "allowed control-plane client certificate CN")
		edgeListen := strings.TrimSpace(os.Getenv("GW_EDGE_LISTEN"))
		fs.StringVar(&edgeListen, "edge-listen", edgeListen, "optional edge port-443 TLS SNI multiplexer listen address (e.g. 0.0.0.0:443)")
		gatewayID := strings.TrimSpace(os.Getenv("GW_ID"))
		if gatewayID == "" {
			gatewayID = "default"
		}
		fs.StringVar(&gatewayID, "gateway-id", gatewayID, "gateway identifier for SD-WAN mesh and SLA telemetry")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		rest := fs.Args()
		if len(rest) == 4 {
			return serve(rest[0], rest[1], rest[2], rest[3], mtlsCfg, edgeListen, gatewayID)
		}
	case "bootstrap":
		if len(args) == 2 {
			return bootstrap(args[1])
		}
	case "learn-address":
		if len(args) == 4 || len(args) == 5 {
			var commonName string
			if len(args) == 5 {
				commonName = args[4]
			}
			return gateway.LearnAddress(args[1], args[2], args[3], commonName)
		}
	}
	return errors.New(usage)
}

func bootstrap(iface string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	firewall, err := gateway.NewFirewall(gateway.Interfaces{OpenVPN: iface, WireGuard: wireGuardInterface})
	if err != nil {
		return err
	}
	return firewall.Bootstrap(ctx)
}
