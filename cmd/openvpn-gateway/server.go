package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/sysmetrics"
	gatewayruntime "github.com/goairix/openvpn/internal/infrastructure/runtime/coordinator"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/dnsproxy"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/flowlog"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/ipsec"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/qos"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/vpn"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wireguard"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wstunnel"
)

func serve(iface, socket, instanceDir, publicHost string, mtlsCfg gateway.MTLSConfig) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	firewall, err := gateway.NewFirewall(gateway.Interfaces{OpenVPN: iface, WireGuard: wireGuardInterface, IPsec: "xfrm-vpn"})
	if err != nil {
		return err
	}
	// Install default-deny rules before opening either VPN runtime.
	bootCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := firewall.BlockOnStart(bootCtx); err != nil {
		return err
	}
	runtime, err := vpn.Open(instanceDir, publicHost)
	if err != nil {
		return err
	}
	wg, err := wireguard.Open(instanceDir)
	if err != nil {
		return err
	}
	coordinator, err := gatewayruntime.Open(instanceDir, runtime, wg, firewall.ConfigBarrier)
	if err != nil {
		return err
	}
	firewall.PrepareRuntime = coordinator.Prepare
	firewall.CompleteRuntime = coordinator.Complete
	firewall.ReadRuntime = coordinator.Status
	firewall.ApplyQoS = func(applyCtx context.Context, snap gateway.Snapshot) error {
		return qos.Apply(applyCtx, map[domain.VPNProtocol]string{
			domain.ProtocolOpenVPN:   iface,
			domain.ProtocolWireGuard: wireGuardInterface,
		}, qos.DeviceRatesFromSnapshot(snap))
	}
	flowAgg := flowlog.NewAggregator(flowlog.DefaultMaxEntries)
	dnsSrv := dnsproxy.NewServer(dnsproxy.NewAggregator(dnsproxy.DefaultMaxEntries), true)
	defer dnsSrv.Close()
	firewall.ApplyDNSProxy = dnsSrv.ApplySnapshot
	wsSrv := wstunnel.NewServer(instanceDir + "/wireguard")
	defer wsSrv.Close()
	firewall.ApplyWSTunnel = wsSrv.ApplySnapshot
	ipsecRt, err := ipsec.Open(instanceDir)
	if err != nil {
		return err
	}
	firewall.ApplyIPsec = ipsecRt.ApplySnapshot
	mux := http.NewServeMux()
	firewall.Register(mux)
	runtime.Register(mux)
	wg.Register(mux)
	flowAgg.Register(mux)
	dnsSrv.Register(mux)
	ipsecRt.Register(mux)
	gatewayruntime.RegisterDiagnostics(mux, instanceDir, wireGuardInterface, firewall, runtime)
	netCollector := sysmetrics.NewCollector(instanceDir)
	gatewayruntime.RegisterNetMetrics(mux, netCollector)
	gatewayruntime.RegisterServiceLogs(mux)
	go netCollector.RunNetworkLoop(ctx)
	go runtime.RefreshCRL(ctx)
	go flowlog.StartReader(ctx, flowAgg)

	log.Printf("openvpn-gateway ready: socket=%s openvpn_iface=%s wg_iface=%s public_host=%s mtls=%v",
		socket, iface, wireGuardInterface, publicHost, mtlsCfg.Enabled())

	if !mtlsCfg.Enabled() {
		return gateway.Serve(ctx, socket, mux)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	errCh := make(chan error, 2)
	go func() {
		errCh <- gateway.Serve(runCtx, socket, mux)
	}()
	go func() {
		errCh <- gateway.ServeMTLS(runCtx, mtlsCfg, mux)
	}()
	firstErr := <-errCh
	cancelRun()
	secondErr := <-errCh
	return errors.Join(firstErr, secondErr)
}
