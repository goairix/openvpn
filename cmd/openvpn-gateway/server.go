package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/snimux"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/sysmetrics"
	gatewayruntime "github.com/goairix/openvpn/internal/infrastructure/runtime/coordinator"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/dnsproxy"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/flowlog"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/ipsec"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/linkprobe"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/mesh"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/pbr"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/qos"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/vpn"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wireguard"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wstunnel"
)

func serve(iface, socket, instanceDir, publicHost string, mtlsCfg gateway.MTLSConfig, edgeListen, gatewayID string) error {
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
	meshRt, err := mesh.Open(instanceDir)
	if err != nil {
		return err
	}
	pbrMgr := pbr.NewManager()
	prober := linkprobe.NewProber(gatewayID)
	dnsSrv.SetAnswerHook(func(_ context.Context, qname string, ips []netip.Addr, ttl time.Duration) {
		pbrMgr.EnqueueDNSAnswer(qname, ips, ttl)
	})
	firewall.ApplyMesh = func(mctx context.Context, snap gateway.Snapshot) error {
		prober.UpdateFromSnapshot(snap)
		return meshRt.ApplySnapshot(mctx, snap)
	}
	firewall.ApplyPBR = func(pctx context.Context, snap gateway.Snapshot) error {
		prober.UpdateFromSnapshot(snap)
		return pbrMgr.ApplySnapshot(pctx, snap)
	}
	var edgeMux *snimux.Mux
	if trimmedEdgeListen := strings.TrimSpace(edgeListen); trimmedEdgeListen != "" {
		firewall.EdgeMuxListenAddr = trimmedEdgeListen
		edgeMux = snimux.New(snimux.Config{}, snimux.NewSafeDialer(snimux.DefaultDialTimeout, nil))
		edgeMux.SetEnabled(false)
		firewall.ApplyEdgeMux = func(_ context.Context, snap gateway.Snapshot) error {
			if snap.EdgeMux == nil || !snap.EdgeMux.Enabled || snap.EdgeMux.DeployMode != netmodel.SNIDeployEdgeGateway {
				edgeMux.SetEnabled(false)
				edgeMux.UpdateRoutes(nil)
				return nil
			}
			cfg := netmodel.SNIMuxConfig{
				Enabled:             snap.EdgeMux.Enabled,
				DeployMode:          snap.EdgeMux.DeployMode,
				HandshakeTimeoutSec: snap.EdgeMux.HandshakeTimeoutSec,
				MaxHelloBytes:       snap.EdgeMux.MaxHelloBytes,
				LocalWSTunnelAddr:   snap.EdgeMux.LocalWSTunnelAddr,
				LocalOpenVPNAddr:    snap.EdgeMux.LocalOpenVPNAddr,
			}
			routes := make([]netmodel.TLSPassthroughRoute, len(snap.EdgeMux.Routes))
			for i, r := range snap.EdgeMux.Routes {
				routes[i] = netmodel.TLSPassthroughRoute{
					ID:             r.ID,
					Name:           r.Name,
					SNIHost:        r.SNIHost,
					TargetKind:     r.TargetKind,
					TargetAddr:     r.TargetAddr,
					ConnectorID:    r.ConnectorID,
					AllowedCIDRs:   r.AllowedCIDRs,
					MaxConnections: r.MaxConnections,
					Enabled:        r.Enabled,
				}
			}
			edgeMux.UpdateConfig(time.Duration(cfg.HandshakeTimeoutSec)*time.Second, cfg.MaxHelloBytes)
			edgeMux.SetEnabled(true)
			edgeMux.UpdateRoutes(snimux.CompileTargets(cfg, routes))
			return nil
		}
		edgeLn, err := net.Listen("tcp", edgeListen)
		if err != nil {
			return err
		}
		defer edgeLn.Close()
		go func() {
			// Discard unmatched fallback connections on pure edge gateways.
			fln := edgeMux.FallbackListener()
			for {
				c, err := fln.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		go func() {
			if err := edgeMux.Serve(ctx, edgeLn); err != nil && ctx.Err() == nil {
				log.Printf("edge sni mux stopped: %v", err)
			}
		}()
	}
	mux := http.NewServeMux()
	firewall.Register(mux)
	runtime.Register(mux)
	wg.Register(mux)
	flowAgg.Register(mux)
	dnsSrv.Register(mux)
	ipsecRt.Register(mux)
	meshRt.Register(mux)
	prober.Register(mux)
	gatewayruntime.RegisterDiagnostics(mux, instanceDir, wireGuardInterface, firewall, runtime)
	netCollector := sysmetrics.NewCollector(instanceDir)
	gatewayruntime.RegisterNetMetrics(mux, netCollector)
	gatewayruntime.RegisterServiceLogs(mux)
	go netCollector.RunNetworkLoop(ctx)
	go runtime.RefreshCRL(ctx)
	go flowlog.StartReader(ctx, flowAgg)
	go prober.Run(ctx)
	go pbrMgr.RunWorker(ctx)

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
