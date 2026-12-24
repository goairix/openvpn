package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

// wireGuardInterface is the main WireGuard interface in the gateway firewall.
const wireGuardInterface = "wg-vpn"

const usage = "usage: openvpn-gateway serve IFACE SOCKET INSTANCE_DIR PUBLIC_HOST | bootstrap IFACE | learn-address CCD_DIR OP ADDR [CN]"

func main() {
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
	case "serve":
		if len(args) == 5 {
			return serve(args[1], args[2], args[3], args[4])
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
