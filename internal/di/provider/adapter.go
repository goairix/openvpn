package provider

import (
	"sync"

	authsvc "github.com/goairix/openvpn/internal/domain/auth/service"
	idport "github.com/goairix/openvpn/internal/domain/identity/port"
	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	idadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/identity"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/notify"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/secretbox"
	dataplane "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/vpn"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wireguard"
)

// ProvideMutationLock creates the shared control-plane mutation mutex coordinating API mutations,
// directory sync commits, and gateway reconciliation.
func ProvideMutationLock() *sync.Mutex {
	return &sync.Mutex{}
}

// ProvideSecretBox loads the optional master encryption key file for at-rest secret sealing.
func ProvideSecretBox(cfg AdminConfig) (*secretbox.Box, error) {
	if cfg.EncryptionKeyFile == "" {
		return nil, nil
	}
	return secretbox.LoadFile(cfg.EncryptionKeyFile)
}

// ProvideSecretCipher adapts SecretBox to shared/port.SecretCipher.
func ProvideSecretCipher(box *secretbox.Box) sharedport.SecretCipher {
	return sharedadapter.NewSecretCipher(box)
}

// ProvideClock returns the system UTC clock adapter.
func ProvideClock() sharedport.Clock {
	return sharedadapter.NewSystemClock()
}

// ProvideIDGenerator returns the crypto random hex ID generator adapter.
func ProvideIDGenerator() sharedport.IDGenerator {
	return sharedadapter.NewCryptoIDGenerator()
}

// ProvideLoginGuard constructs the shared IP/account login rate limiter.
func ProvideLoginGuard() *authsvc.LoginGuard {
	return authsvc.NewLoginGuard()
}

// ProvidePasswordPolicy constructs the shared local password complexity policy service.
func ProvidePasswordPolicy() *idsvc.PasswordPolicyService {
	return idsvc.NewPasswordPolicyService()
}

// ProvidePasswordHasher constructs the bcrypt password hashing adapter.
func ProvidePasswordHasher() idport.PasswordHasher {
	return idadapter.NewBcryptHasher()
}

// ProvideGatewayClient constructs the local Unix socket client communicating with openvpn-gateway.
func ProvideGatewayClient(cfg AdminConfig) *dataplane.Client {
	return dataplane.NewClient(cfg.GatewaySocket)
}

// ProvideVPNClient constructs the OpenVPN runtime RPC client over the gateway socket.
func ProvideVPNClient(gw *dataplane.Client) vpn.Client {
	return vpn.Client{Gateway: gw}
}

// ProvideWireGuardClient constructs the WireGuard runtime RPC client over the gateway socket.
func ProvideWireGuardClient(gw *dataplane.Client) wireguard.Client {
	return wireguard.Client{Socket: gw}
}

// ProvideNotifier constructs the asynchronous alert webhook dispatcher.
func ProvideNotifier() *notify.Dispatcher {
	return notify.NewDispatcher(auth.NetGuardOptions{AllowPrivate: true})
}

// ProvideOIDCClient constructs the OIDC discovery/token HTTP client.
func ProvideOIDCClient() *auth.OIDCClient {
	return auth.NewOIDCClient(auth.NetGuardOptions{AllowPrivate: true})
}

// ProvideDefaultLDAP wraps the environment-provided default LDAP configuration.
func ProvideDefaultLDAP(cfg AdminConfig) DefaultLDAPConfig {
	return DefaultLDAPConfig{Config: ToLegacyLDAP(cfg.DefaultLDAP)}
}
