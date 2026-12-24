package port

import (
	"context"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
)

// OIDCProvider validates outbound URLs and performs OIDC discovery, PKCE authorization, and token verification.
type OIDCProvider interface {
	ValidateIssuerURL(rawURL string) error
	ValidateRedirectURL(rawURL string) error
	GeneratePKCE() (verifier string, challenge string, err error)
	Discover(ctx context.Context, issuerURL string) (authmodel.OIDCDiscovery, error)
	BuildAuthURL(ctx context.Context, cfg authmodel.OIDCConfig, state, nonce, codeChallenge string) (string, error)
	ExchangeAndVerify(ctx context.Context, cfg authmodel.OIDCConfig, clientSecret, code, verifier, expectedNonce string) (authmodel.OIDCClaims, error)
}
