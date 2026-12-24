package modules

import (
	"github.com/google/wire"

	credapp "github.com/goairix/openvpn/internal/application/credential/service"
	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	credport "github.com/goairix/openvpn/internal/domain/credential/port"
	credadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/credential"
	legacyapp "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/credential"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/vpn"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wireguard"
	credhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/credential"
)

// ProvideLegacyCredentialEngine wires the gateway-backed PKI/WireGuard credential issuer with a
// strictly one-way PublishCoordinator callback (eliminating the historical admin backfill cycle).
func ProvideLegacyCredentialEngine(
	mgmt *legacyapp.Service,
	vpnClient vpn.Client,
	wgClient wireguard.Client,
	coordinator *gwapp.PublishCoordinator,
) *credential.Service {
	return &credential.Service{
		DB:        mgmt,
		VPN:       vpnClient,
		WireGuard: wgClient,
		Publish:   coordinator.Publish,
	}
}

// ProvideCredentialBackend adapts the credential engine to domain/credential/port.CredentialBackend.
func ProvideCredentialBackend(engine *credential.Service) credport.CredentialBackend {
	return credadapter.NewGatewayBackendAdapter(engine)
}

// ProvideDeviceReadRepository constructs the credential read-side repository adapter.
func ProvideDeviceReadRepository(
	committer *uow.PolicyCommitter,
	mgmt *legacyapp.Service,
	vpnClient vpn.Client,
) credport.DeviceReadRepository {
	return credadapter.NewDeviceReadRepositoryAdapter(committer, mgmt, vpnClient.DeviceCertExpiry)
}

// ProvideWindowsBundleBuilder constructs the Windows WireGuard ZIP bundle adapter.
func ProvideWindowsBundleBuilder() credport.WindowsBundleBuilder {
	return credadapter.NewWindowsBundleAdapter()
}

// CredentialModuleSet wires user multi-device and dedicated site credential services and handlers.
var CredentialModuleSet = wire.NewSet(
	ProvideLegacyCredentialEngine,
	ProvideCredentialBackend,
	ProvideDeviceReadRepository,
	ProvideWindowsBundleBuilder,
	credapp.NewDeviceService,
	credhandler.NewDeviceHandler,
	credapp.NewSiteCredentialService,
	credhandler.NewSiteCredentialHandler,
)
