package di

import (
	"net/http"
	"sync"

	"github.com/google/wire"

	"github.com/goairix/openvpn/internal/di/modules"
	"github.com/goairix/openvpn/internal/di/provider"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo"
	accesshandler "github.com/goairix/openvpn/internal/interfaces/http/handler/access"
	authhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/auth"
	credhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/credential"
	gwhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/gateway"
	idhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/identity"
	nethandler "github.com/goairix/openvpn/internal/interfaces/http/handler/network"
	obshandler "github.com/goairix/openvpn/internal/interfaces/http/handler/observability"
	statehandler "github.com/goairix/openvpn/internal/interfaces/http/handler/state"
	"github.com/goairix/openvpn/internal/interfaces/http/middleware"
	"github.com/goairix/openvpn/internal/interfaces/http/router"
)

// ProvideRouterDeps assembles all module HTTP handlers and middleware dependencies into router.Deps.
func ProvideRouterDeps(
	cfg provider.AdminConfig,
	auth middleware.SessionAuthenticator,
	bearerAuth middleware.BearerAuthenticator,
	mutationMu *sync.Mutex,
	trusted provider.TrustedProxies,
	sessionHandler *authhandler.SessionHandler,
	apiTokenHandler *authhandler.APITokenHandler,
	webAuthnHandler *authhandler.WebAuthnHandler,
	mfaHandler *authhandler.MFAHandler,
	stepUpHandler *authhandler.StepUpHandler,
	oidcHandler *authhandler.OIDCHandler,
	accountHandler *idhandler.AccountHandler,
	directoryHandler *idhandler.DirectoryHandler,
	cloudDirectoryHandler *idhandler.CloudDirectoryHandler,
	scimHandler *idhandler.SCIMHandler,
	resourceHandler *accesshandler.ResourceHandler,
	fqdnHandler *accesshandler.FQDNHandler,
	governanceHandler *accesshandler.GovernanceHandler,
	geoIPHandler *accesshandler.GeoIPHandler,
	accessRequestHandler *accesshandler.AccessRequestHandler,
	reviewHandler *accesshandler.ReviewHandler,
	grantHandler *accesshandler.GrantHandler,
	simulateHandler *accesshandler.SimulateHandler,
	ztnaHandler *accesshandler.ZTNAHandler,
	openVPNHandler *nethandler.OpenVPNHandler,
	qosHandler *nethandler.QoSHandler,
	wireGuardHandler *nethandler.WireGuardHandler,
	siteHandler *nethandler.SiteHandler,
	siteHAHandler *nethandler.SiteHAHandler,
	routingHandler *nethandler.RoutingHandler,
	ipsecHandler *nethandler.IPsecHandler,
	edgeMuxHandler *nethandler.EdgeMuxHandler,
	edgeTunnelHandler *nethandler.EdgeTunnelHandler,
	managedProxyHandler *nethandler.ManagedProxyHandler,
	sdwanHandler *nethandler.SDWANHandler,
	deviceHandler *credhandler.DeviceHandler,
	siteCredentialHandler *credhandler.SiteCredentialHandler,
	publishHandler *gwhandler.PublishHandler,
	runtimeHandler *gwhandler.RuntimeHandler,
	clusterHandler *gwhandler.ClusterHandler,
	auditHandler *obshandler.AuditHandler,
	alertHandler *obshandler.AlertHandler,
	syslogHandler *obshandler.SyslogHandler,
	historyMetricsHandler *obshandler.HistoryMetricsHandler,
	flowHandler *obshandler.FlowHandler,
	dnsProxyHandler *obshandler.DNSProxyHandler,
	anomalyHandler *obshandler.AnomalyHandler,
	backupHandler *obshandler.BackupHandler,
	overviewHandler *obshandler.OverviewHandler,
	serviceLogHandler *obshandler.ServiceLogHandler,
	stateHandler *statehandler.Handler,
) router.Deps {
	return router.Deps{
		Authenticator:         auth,
		BearerAuthenticator:   bearerAuth,
		MutationMu:            mutationMu,
		TrustedProxies:        trusted,
		StaticDir:             cfg.StaticDir,
		ServerVersion:         buildinfo.Version,
		ClientReleasesDir:     cfg.ClientReleasesDir,
		SessionHandler:        sessionHandler,
		APITokenHandler:       apiTokenHandler,
		WebAuthnHandler:       webAuthnHandler,
		MFAHandler:            mfaHandler,
		StepUpHandler:         stepUpHandler,
		OIDCHandler:           oidcHandler,
		AccountHandler:        accountHandler,
		DirectoryHandler:      directoryHandler,
		CloudDirectoryHandler: cloudDirectoryHandler,
		SCIMHandler:           scimHandler,
		ResourceHandler:       resourceHandler,
		FQDNHandler:           fqdnHandler,
		GovernanceHandler:     governanceHandler,
		GeoIPHandler:          geoIPHandler,
		AccessRequestHandler:  accessRequestHandler,
		ReviewHandler:         reviewHandler,
		GrantHandler:          grantHandler,
		SimulateHandler:       simulateHandler,
		ZTNAHandler:           ztnaHandler,
		OpenVPNHandler:        openVPNHandler,
		QoSHandler:            qosHandler,
		WireGuardHandler:      wireGuardHandler,
		SiteHandler:           siteHandler,
		SiteHAHandler:         siteHAHandler,
		RoutingHandler:        routingHandler,
		IPsecHandler:          ipsecHandler,
		EdgeMuxHandler:        edgeMuxHandler,
		EdgeTunnelHandler:     edgeTunnelHandler,
		ManagedProxyHandler:   managedProxyHandler,
		SDWANHandler:          sdwanHandler,
		DeviceHandler:         deviceHandler,
		SiteCredentialHandler: siteCredentialHandler,
		PublishHandler:        publishHandler,
		RuntimeHandler:        runtimeHandler,
		ClusterHandler:        clusterHandler,
		AuditHandler:          auditHandler,
		AlertHandler:          alertHandler,
		SyslogHandler:         syslogHandler,
		HistoryMetricsHandler: historyMetricsHandler,
		FlowHandler:           flowHandler,
		DNSProxyHandler:       dnsProxyHandler,
		AnomalyHandler:        anomalyHandler,
		BackupHandler:         backupHandler,
		OverviewHandler:       overviewHandler,
		ServiceLogHandler:     serviceLogHandler,
		StateHandler:          stateHandler,
	}
}

// ModulesSet aggregates all 7 bounded-context Wire sets and the HTTP router assembly.
var ModulesSet = wire.NewSet(
	modules.ObservabilityModuleSet,
	modules.GatewayModuleSet,
	modules.AuthModuleSet,
	modules.CredentialModuleSet,
	modules.IdentityModuleSet,
	modules.NetworkModuleSet,
	modules.AccessModuleSet,
	ProvideRouterDeps,
	provider.ProvideHTTPHandler,
)

var _ http.Handler
