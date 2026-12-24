package model

// OIDCConfig stores OpenID Connect single sign-on provider settings.
// EncryptedClientSecret holds AES-256-GCM sealed ciphertext and is never returned to API clients.
type OIDCConfig struct {
	Enabled               bool     `json:",omitempty"`
	DisplayName           string   `json:",omitempty"`
	IssuerURL             string   `json:",omitempty"`
	ClientID              string   `json:",omitempty"`
	EncryptedClientSecret string   `json:",omitempty"`
	RedirectURL           string   `json:",omitempty"`
	Scopes                []string `json:",omitempty"`
	UsernameClaim         string   `json:",omitempty"`
	AllowedSources        []string `json:",omitempty"`
}

// OIDCDiscovery holds the verified OIDC provider metadata returned by discovery tests.
type OIDCDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// OIDCClaims holds verified identity claims extracted from an OIDC ID Token.
type OIDCClaims struct {
	Issuer            string
	Subject           string
	PreferredUsername string
	Email             string
	EmailVerified     bool
	Nonce             string
	Raw               map[string]any
}

// ClaimString reads the named claim string from standard or custom OIDC claims.
// It never silently falls back to an unverified email claim.
func (c OIDCClaims) ClaimString(name string) string {
	switch name {
	case "", "preferred_username":
		return c.PreferredUsername
	case "email":
		return c.Email
	case "sub":
		return c.Subject
	default:
		if v, ok := c.Raw[name].(string); ok {
			return v
		}
		return ""
	}
}

// OIDCTransaction is the short-lived PKCE/State/Nonce envelope sealed inside the login cookie.
type OIDCTransaction struct {
	State     string `json:"s"`
	Nonce     string `json:"n"`
	Verifier  string `json:"v"`
	Realm     string `json:"r"`
	ExpiresAt int64  `json:"e"`
}

// OIDCUserCandidate carries the minimal user attributes required for deterministic OIDC account matching.
type OIDCUserCandidate struct {
	ID             string
	Username       string
	Source         string
	ExternalID     string
	Admin          bool
	Enabled        bool
	SourceDisabled bool
	Deleted        bool
	PasswordHash   string
}
