package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/goairix/openvpn/internal/gateway"
	gatewayruntime "github.com/goairix/openvpn/internal/runtime/gateway"
	"github.com/goairix/openvpn/internal/runtime/vpn"
	"github.com/goairix/openvpn/internal/runtime/wireguard"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) >= 4 && len(args) <= 5 && args[0] == "learn-address" {
		var name string
		if len(args) == 5 {
			name = args[4]
		}
		return gateway.LearnAddress(args[1], args[2], args[3], name)
	}
	if len(args) == 2 && args[0] == "bootstrap" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		firewall, err := gateway.NewFirewall(gateway.Interfaces{OpenVPN: args[1], WireGuard: "wg-vpn"})
		if err != nil {
			return err
		}
		return firewall.Bootstrap(ctx)
	}
	if len(args) == 5 && args[0] == "serve" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		firewall, err := gateway.NewFirewall(gateway.Interfaces{OpenVPN: args[1], WireGuard: "wg-vpn"})
		if err != nil {
			return err
		}
		bootCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := firewall.BlockOnStart(bootCtx); err != nil {
			return err
		}
		runtime, err := vpn.Open(args[3], args[4])
		if err != nil {
			return err
		}
		wg, err := wireguard.Open(args[3])
		if err != nil {
			return err
		}
		coordinator, err := gatewayruntime.Open(args[3], runtime, wg, firewall.ConfigBarrier)
		if err != nil {
			return err
		}
		firewall.PrepareRuntime = coordinator.Prepare
		firewall.CompleteRuntime = coordinator.Complete
		firewall.ReadRuntime = coordinator.Status
		mux := http.NewServeMux()
		firewall.Register(mux)
		runtime.Register(mux)
		wg.Register(mux)
		go runtime.RefreshCRL(ctx)
		return gateway.Serve(ctx, args[2], mux)
	}
	return fmt.Errorf("usage: openvpn-gateway serve IFACE SOCKET INSTANCE_DIR PUBLIC_HOST | bootstrap IFACE | learn-address CCD_DIR OP ADDR [CN]")
}
