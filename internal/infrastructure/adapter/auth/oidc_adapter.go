package auth

import (
	"context"
	"errors"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authport "github.com/goairix/openvpn/internal/domain/auth/port"
	legacyauth "github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
)

// OIDCAdapter adapts *legacyauth.OIDCClient to domain/auth/port.OIDCProvider.
type OIDCAdapter struct {
	client *legacyauth.OIDCClient
}

var _ authport.OIDCProvider = (*OIDCAdapter)(nil)

// NewOIDCAdapter wraps client (creating a default SSRF-guarded client if nil).
func NewOIDCAdapter(client *legacyauth.OIDCClient) *OIDCAdapter {
	if client == nil {
		client = legacyauth.NewOIDCClient(legacyauth.NetGuardOptions{AllowPrivate: true})
	}
	return &OIDCAdapter{client: client}
}

func (a *OIDCAdapter) ValidateIssuerURL(rawURL string) error {
	parsed, err := legacyauth.ValidateOutboundURLWithOptions(rawURL, a.client.NetOpts)
	if err != nil {
		return err
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("OIDC IssuerURL 不能包含查询参数或锚点")
	}
	return nil
}

func (a *OIDCAdapter) ValidateRedirectURL(rawURL string) error {
	_, err := legacyauth.ValidateOutboundURLWithOptions(rawURL, a.client.NetOpts)
	return err
}

func (a *OIDCAdapter) GeneratePKCE() (string, string, error) {
	return legacyauth.GeneratePKCE()
}

func (a *OIDCAdapter) Discover(ctx context.Context, issuerURL string) (authmodel.OIDCDiscovery, error) {
	doc, err := a.client.Discover(ctx, issuerURL)
	if err != nil {
		return authmodel.OIDCDiscovery{}, err
	}
	return authmodel.OIDCDiscovery{
		Issuer:                doc.Issuer,
		AuthorizationEndpoint: doc.AuthorizationEndpoint,
		TokenEndpoint:         doc.TokenEndpoint,
		JWKSURI:               doc.JWKSURI,
	}, nil
}

func (a *OIDCAdapter) BuildAuthURL(
	ctx context.Context,
	cfg authmodel.OIDCConfig,
	state, nonce, codeChallenge string,
) (string, error) {
	return a.client.BuildAuthURL(ctx, legacyauth.OIDCProviderConfig{
		IssuerURL:   cfg.IssuerURL,
		ClientID:    cfg.ClientID,
		RedirectURL: cfg.RedirectURL,
		Scopes:      cfg.Scopes,
	}, state, nonce, codeChallenge)
}

func (a *OIDCAdapter) ExchangeAndVerify(
	ctx context.Context,
	cfg authmodel.OIDCConfig,
	clientSecret, code, verifier, expectedNonce string,
) (authmodel.OIDCClaims, error) {
	claims, err := a.client.ExchangeAndVerify(ctx, legacyauth.OIDCProviderConfig{
		IssuerURL:     cfg.IssuerURL,
		ClientID:      cfg.ClientID,
		ClientSecret:  clientSecret,
		RedirectURL:   cfg.RedirectURL,
		Scopes:        cfg.Scopes,
		UsernameClaim: cfg.UsernameClaim,
	}, code, verifier, expectedNonce)
	if err != nil {
		return authmodel.OIDCClaims{}, err
	}
	return authmodel.OIDCClaims{
		Issuer:            claims.Issuer,
		Subject:           claims.Subject,
		PreferredUsername: claims.PreferredUsername,
		Email:             claims.Email,
		EmailVerified:     claims.EmailVerified,
		Nonce:             claims.Nonce,
		Raw:               claims.Raw,
	}, nil
}
