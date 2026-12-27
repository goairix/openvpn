package modules

import (
	"context"
	"net/netip"
	"strings"

	"github.com/google/wire"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	netapp "github.com/goairix/openvpn/internal/application/network/service"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	"github.com/goairix/openvpn/internal/di/provider"
	gwrepoContract "github.com/goairix/openvpn/internal/domain/gateway/repository"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepoContract "github.com/goairix/openvpn/internal/domain/network/repository"
	netsvc "github.com/goairix/openvpn/internal/domain/network/service"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	netadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/network"
	legacyapp "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	netrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/network"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/egressproxy"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/instance"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/ipsec"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/revtunnel"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/vpn"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wireguard"
	nethandler "github.com/goairix/openvpn/internal/interfaces/http/handler/network"
)

// ProvideNetworkRepository constructs the network persistence repository.
func ProvideNetworkRepository(committer *uow.PolicyCommitter, mgmt *legacyapp.Service, db *store.Store) *netrepo.Repository {
	repo := netrepo.NewRepository(committer, mgmt)
	repo.SetTokenLookup(db)
	return repo
}

// ProvideNetworkConfigRepository binds *netrepo.Repository to NetworkConfigRepository.
func ProvideNetworkConfigRepository(r *netrepo.Repository) netrepoContract.NetworkConfigRepository {
	return r
}

// ProvideSiteRepository binds *netrepo.Repository to SiteRepository.
func ProvideSiteRepository(r *netrepo.Repository) netrepoContract.SiteRepository {
	return r
}

// ProvideTopologyValidator constructs the pure network topology validator domain service.
func ProvideTopologyValidator() *netsvc.TopologyValidator {
	return netsvc.NewTopologyValidator()
}

// ProvideOpenVPNNormalizer constructs the OpenVPN config validator/normalizer adapter.
func ProvideOpenVPNNormalizer() netapp.OpenVPNConfigNormalizer {
	return netadapter.NewOpenVPNConfigNormalizer()
}

type openVPNRuntimeAdapter struct {
	gw        *firewall.Client
	vpnClient vpn.Client
}

func (a openVPNRuntimeAdapter) ReadConfig(ctx context.Context) (*netmodel.OpenVPNConfig, error) {
	cfg, err := a.vpnClient.ReadConfig(ctx)
	if err != nil || cfg == nil {
		return nil, err
	}
	res := netadapter.FromDomainOpenVPNConfig(*cfg)
	return &res, nil
}

func (a openVPNRuntimeAdapter) PublishConfig(ctx context.Context, cfg netmodel.OpenVPNConfig) error {
	return a.vpnClient.PublishConfig(ctx, netadapter.ToDomainOpenVPNConfig(cfg))
}

func (a openVPNRuntimeAdapter) ConfigBarrier(ctx context.Context, paused bool) error {
	return a.gw.ConfigBarrier(ctx, paused)
}

func (a openVPNRuntimeAdapter) ConfigReady(ctx context.Context) error {
	return a.vpnClient.Ready(ctx)
}

var _ instance.Config

// ProvideOpenVPNRuntimePort adapts gateway and vpn clients to OpenVPNRuntimeConfigPort.
func ProvideOpenVPNRuntimePort(gw *firewall.Client, vpnClient vpn.Client) netapp.OpenVPNRuntimeConfigPort {
	return openVPNRuntimeAdapter{gw: gw, vpnClient: vpnClient}
}

type wireGuardPSKRotatorAdapter struct {
	wg wireguard.Client
}

func (a wireGuardPSKRotatorAdapter) RotatePSK(ctx context.Context, deviceID string) error {
	return a.wg.RotatePSK(ctx, deviceID)
}

// ProvideWireGuardPSKRotator adapts wireguard.Client to WireGuardPSKRotator.
func ProvideWireGuardPSKRotator(wg wireguard.Client) netapp.WireGuardPSKRotator {
	if wg.Socket == nil {
		return nil
	}
	return wireGuardPSKRotatorAdapter{wg: wg}
}

type ipsecProfileExporterAdapter struct {
	client ipsec.Client
}

func (a ipsecProfileExporterAdapter) ExportProfile(ctx context.Context, cfg netmodel.IPsecConfig, username, format string, routes []netip.Prefix) (string, error) {
	if a.client.Socket != nil {
		if out, err := a.client.ExportProfile(ctx, ipsec.ProfileSocketRequest{
			Username:   username,
			Format:     format,
			PublicHost: cfg.PublicHost,
			ServerID:   cfg.ServerID,
			Routes:     routes,
			DNS:        cfg.DNS,
			DNSDomains: cfg.DNSDomains,
		}); err == nil {
			return out, nil
		}
	}
	in := ipsec.ProfileRenderInput{
		Username:   username,
		PublicHost: cfg.PublicHost,
		ServerID:   cfg.ServerID,
		Routes:     routes,
		DNS:        cfg.DNS,
		DNSDomains: cfg.DNSDomains,
	}
	if strings.EqualFold(format, "powershell") || strings.EqualFold(format, "ps1") {
		return ipsec.RenderWindowsPowerShell(in), nil
	}
	return ipsec.RenderAppleMobileConfig(in), nil
}

// ProvideIPsecProfileExporter adapts gateway IPsec client + local fallback renderer to IPsecProfileExporter.
func ProvideIPsecProfileExporter(gw *firewall.Client) netapp.IPsecProfileExporter {
	return ipsecProfileExporterAdapter{client: ipsec.Client{Socket: gw}}
}

// ProvideOpenVPNConfigService constructs the OpenVPN configuration service.
func ProvideOpenVPNConfigService(
	repo netrepoContract.NetworkConfigRepository,
	uow sharedport.PolicyUnitOfWork,
	normalizer netapp.OpenVPNConfigNormalizer,
	runtime netapp.OpenVPNRuntimeConfigPort,
	publisher *gwapp.PublishCoordinator,
) *netapp.OpenVPNConfigService {
	return netapp.NewOpenVPNConfigService(repo, uow, normalizer, runtime, publisher)
}

// ProvideSiteHAService constructs the dedicated access node HA election & manual switch service.
func ProvideSiteHAService(
	sites netrepoContract.SiteRepository,
	configs netrepoContract.NetworkConfigRepository,
	uow sharedport.PolicyUnitOfWork,
	alerts *obsapp.AlertService,
	mgmt *legacyapp.Service,
	clock sharedport.Clock,
) *netapp.SiteHAService {
	return netapp.NewSiteHAService(sites, configs, uow, alerts, mgmt.SyncDynamicPolicy, clock)
}

// ProvideEdgeMuxService constructs EdgeMuxService wired with live process startup capability probing.
func ProvideEdgeMuxService(
	cfg provider.AdminConfig,
	configs netrepoContract.NetworkConfigRepository,
	uow sharedport.PolicyUnitOfWork,
	ids sharedport.IDGenerator,
	cluster *gwapp.GatewayClusterService,
) *netapp.EdgeMuxService {
	svc := netapp.NewEdgeMuxService(configs, uow, ids)
	svc.SetRuntimeProbe(func(ctx context.Context) netmodel.SNIMuxRuntimeStatus {
		st := netmodel.SNIMuxRuntimeStatus{}
		if cfg.EnableSNIMux && strings.TrimSpace(cfg.CertPath) != "" {
			st.UnifiedReady = true
			st.UnifiedListenAddr = strings.TrimSpace(cfg.ListenAddr)
		} else if !cfg.EnableSNIMux {
			st.UnifiedReason = "控制面启动时未开启 -enable-sni-mux 参数，无法挂载单机统一 443 形态"
		} else {
			st.UnifiedReason = "控制面未配置 TLS 证书（-tls-cert / -tls-key），无法挂载单机统一 443 形态"
		}
		if cluster != nil {
			edgeGws := cluster.EdgeMuxCapableGateways(ctx)
			if len(edgeGws) > 0 {
				st.EdgeGatewayReady = true
				st.EdgeGateways = make([]netmodel.EdgeMuxGatewayListener, 0, len(edgeGws))
				for _, g := range edgeGws {
					st.EdgeGateways = append(st.EdgeGateways, netmodel.EdgeMuxGatewayListener{
						GatewayID:  g.GatewayID,
						Name:       g.Name,
						ListenAddr: g.ListenAddr,
					})
				}
			}
		}
		if !st.EdgeGatewayReady {
			st.EdgeGatewayReason = "集群中未检测到启用 --edge-listen（如 --edge-listen 0.0.0.0:443）参数的在线边缘网关"
		}
		switch {
		case st.UnifiedReady && !st.EdgeGatewayReady:
			st.LockedMode = netmodel.SNIDeployUnified
		case !st.UnifiedReady && st.EdgeGatewayReady:
			st.LockedMode = netmodel.SNIDeployEdgeGateway
		}
		return st
	})
	return svc
}

// ProvideEdgeTunnelRepository binds *store.Store to EdgeTunnelRepository.
func ProvideEdgeTunnelRepository(db *store.Store) netrepoContract.EdgeTunnelRepository {
	return db
}

// ProvideRevTunnelHub creates the shared outbound reverse tunnel session hub.
func ProvideRevTunnelHub() *revtunnel.Hub {
	return revtunnel.NewHub()
}

// ProvideRevTunnelHubAdapter wraps the hub for application & HTTP WebSocket interfaces.
func ProvideRevTunnelHubAdapter(hub *revtunnel.Hub) *netadapter.RevTunnelHubAdapter {
	return netadapter.NewRevTunnelHubAdapter(hub)
}

// ProvideConnectorHubPort binds RevTunnelHubAdapter to ConnectorHubPort.
func ProvideConnectorHubPort(a *netadapter.RevTunnelHubAdapter) netapp.ConnectorHubPort {
	return a
}

// ProvideWebSocketUpgrader binds RevTunnelHubAdapter to WebSocketUpgrader.
func ProvideWebSocketUpgrader(a *netadapter.RevTunnelHubAdapter) nethandler.WebSocketUpgrader {
	return a
}

// ProvideResourceAccessPort binds ZTNAService to ResourceAccessPort.
func ProvideResourceAccessPort(ztna *accessapp.ZTNAService) netapp.ResourceAccessPort {
	return &netadapter.ZTNAResourceAccessAdapter{ZTNA: ztna}
}

// ProvideManagedProxyServer constructs the live HTTP CONNECT / SOCKS5 zero-trust proxy server.
func ProvideManagedProxyServer(
	tokens *authapp.APITokenService,
	sim *accessapp.SimulateService,
	tunnels *netapp.EdgeTunnelService,
	configs netrepoContract.NetworkConfigRepository,
	hub *revtunnel.Hub,
) *egressproxy.Server {
	authz := &netadapter.ManagedProxyAuthorizer{
		Tokens:  tokens,
		Sim:     sim,
		Tunnels: tunnels,
		Configs: configs,
	}
	return egressproxy.NewServer(authz, hub.Dial, func(rec netmodel.EdgeAccessLog) {
		tunnels.RecordAccessLog(context.Background(), rec)
	})
}

// ProvideSDWANRepository binds *store.Store to SDWANRepository.
func ProvideSDWANRepository(db *store.Store) netrepoContract.SDWANRepository {
	return db
}

// ProvideGeoIPCountryLookup adapts GeoIPService to netapp.GeoIPCountryLookup.
func ProvideGeoIPCountryLookup(geoip *accessapp.GeoIPService) netapp.GeoIPCountryLookup {
	if geoip == nil {
		return nil
	}
	return geoip.Lookup
}

// ProvideSDWANService constructs the M10 SD-WAN orchestration service.
func ProvideSDWANService(
	configs netrepoContract.NetworkConfigRepository,
	sites netrepoContract.SiteRepository,
	sdwanRepo netrepoContract.SDWANRepository,
	clusters gwrepoContract.ClusterRepository,
	uow sharedport.PolicyUnitOfWork,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
	geoip netapp.GeoIPCountryLookup,
) *netapp.SDWANService {
	return netapp.NewSDWANService(configs, sites, sdwanRepo, clusters, uow, ids, clock, geoip)
}

// NetworkModuleSet wires OpenVPN, WireGuard, and dedicated site services and HTTP handlers.
var NetworkModuleSet = wire.NewSet(
	ProvideNetworkRepository,
	ProvideNetworkConfigRepository,
	ProvideSiteRepository,
	ProvideTopologyValidator,
	ProvideOpenVPNNormalizer,
	ProvideOpenVPNRuntimePort,
	ProvideWireGuardPSKRotator,
	ProvideOpenVPNConfigService,
	nethandler.NewOpenVPNHandler,
	netapp.NewQoSService,
	nethandler.NewQoSHandler,
	netapp.NewWireGuardConfigService,
	nethandler.NewWireGuardHandler,
	netapp.NewSiteService,
	nethandler.NewSiteHandler,
	ProvideSiteHAService,
	nethandler.NewSiteHAHandler,
	netapp.NewRoutingService,
	nethandler.NewRoutingHandler,
	ProvideIPsecProfileExporter,
	netapp.NewIPsecService,
	nethandler.NewIPsecHandler,
	ProvideEdgeMuxService,
	nethandler.NewEdgeMuxHandler,
	ProvideEdgeTunnelRepository,
	ProvideRevTunnelHub,
	ProvideRevTunnelHubAdapter,
	ProvideConnectorHubPort,
	ProvideWebSocketUpgrader,
	ProvideResourceAccessPort,
	netapp.NewEdgeTunnelService,
	nethandler.NewEdgeTunnelHandler,
	netapp.NewManagedProxyService,
	nethandler.NewManagedProxyHandler,
	ProvideManagedProxyServer,
	ProvideSDWANRepository,
	ProvideGeoIPCountryLookup,
	ProvideSDWANService,
	nethandler.NewSDWANHandler,
)
