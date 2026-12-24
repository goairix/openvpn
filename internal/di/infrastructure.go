package di

import (
	"github.com/google/wire"

	"github.com/goairix/openvpn/internal/di/provider"
)

// InfrastructureSet provides shared persistence, crypto, clock, ID, gateway RPC, notifier, and listener dependencies.
var InfrastructureSet = wire.NewSet(
	provider.ProvideListenerValidation,
	provider.ProvideTrustedProxies,
	provider.ProvideInitialAdminPassword,
	provider.ProvideMetricsToken,
	provider.ProvideMetricsListener,
	provider.ProvideStore,
	provider.ProvideManagementService,
	provider.ProvidePolicyCommitter,
	provider.ProvidePolicyUnitOfWork,
	provider.ProvideMutationLock,
	provider.ProvideSecretBox,
	provider.ProvideSecretCipher,
	provider.ProvideClock,
	provider.ProvideIDGenerator,
	provider.ProvideLoginGuard,
	provider.ProvidePasswordPolicy,
	provider.ProvidePasswordHasher,
	provider.ProvideGatewayClient,
	provider.ProvideVPNClient,
	provider.ProvideWireGuardClient,
	provider.ProvideNotifier,
	provider.ProvideOIDCClient,
	provider.ProvideDefaultLDAP,
)
