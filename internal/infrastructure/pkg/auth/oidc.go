package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	oidcMaxResponseBytes = 1 << 20 // 1 MiB cap for discovery, JWKS, and token responses.
	jwksRefreshCooldown  = 60 * time.Second
	jwksCacheTTL         = 15 * time.Minute
	discoveryCacheTTL    = 15 * time.Minute
)

// OIDCProviderConfig supplies validated OIDC client parameters (plaintext ClientSecret in memory only).
type OIDCProviderConfig struct {
	IssuerURL     string
	ClientID      string
	ClientSecret  string
	RedirectURL   string
	Scopes        []string
	UsernameClaim string
}

// OIDCDiscovery holds the required OpenID Connect discovery endpoints.
type OIDCDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// OIDCClaims holds the verified claims extracted from an ID Token.
type OIDCClaims struct {
	Issuer            string
	Subject           string
	PreferredUsername string
	Email             string
	EmailVerified     bool
	Nonce             string
	Raw               map[string]any
}

// ClaimString returns the string value of claimName from the verified token payload.
// It never silently falls back to an unverified email claim.
func (c OIDCClaims) ClaimString(claimName string) string {
	switch claimName {
	case "", "preferred_username":
		return c.PreferredUsername
	case "email":
		return c.Email
	case "sub":
		return c.Subject
	default:
		if v, ok := c.Raw[claimName].(string); ok {
			return v
		}
		return ""
	}
}

type jwksKey struct {
	kid string
	key crypto.PublicKey
}

type jwksCacheEntry struct {
	keys      []jwksKey
	fetchedAt time.Time
}

type discoveryCacheEntry struct {
	doc       OIDCDiscovery
	fetchedAt time.Time
}

// OIDCClient performs Discovery, PKCE authorization URL generation, token exchange,
// and RS256/ES256 ID Token signature verification with cached JWKS.
type OIDCClient struct {
	NetOpts NetGuardOptions
	Now     func() time.Time

	clientOnce sync.Once
	client     *http.Client

	mu        sync.Mutex
	discovery map[string]discoveryCacheEntry
	jwks      map[string]jwksCacheEntry
}

// NewOIDCClient creates an OIDC client protected by SSRF and redirect restrictions.
func NewOIDCClient(opts NetGuardOptions) *OIDCClient {
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	return &OIDCClient{
		NetOpts:   opts,
		Now:       time.Now,
		discovery: make(map[string]discoveryCacheEntry),
		jwks:      make(map[string]jwksCacheEntry),
	}
}

func (c *OIDCClient) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *OIDCClient) httpClient() *http.Client {
	c.clientOnce.Do(func() {
		c.client = SafeHTTPClient(c.NetOpts)
	})
	return c.client
}

// GeneratePKCE produces a 256-bit random code_verifier and its S256 code_challenge.
func GeneratePKCE() (verifier string, challenge string, err error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

// Discover fetches and validates the OpenID Connect Discovery metadata for issuerURL.
func (c *OIDCClient) Discover(ctx context.Context, issuerURL string) (OIDCDiscovery, error) {
	issuer := strings.TrimRight(strings.TrimSpace(issuerURL), "/")
	parsed, err := ValidateOutboundURLWithOptions(issuer, c.NetOpts)
	if err != nil {
		return OIDCDiscovery{}, fmt.Errorf("invalid OIDC issuer URL: %w", err)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return OIDCDiscovery{}, fmt.Errorf("invalid OIDC issuer URL: query and fragment are not allowed")
	}
	c.mu.Lock()
	if cached, ok := c.discovery[issuer]; ok && c.now().Sub(cached.fetchedAt) < discoveryCacheTTL {
		c.mu.Unlock()
		return cached.doc, nil
	}
	c.mu.Unlock()

	wellKnown := issuer + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return OIDCDiscovery{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return OIDCDiscovery{}, fmt.Errorf("OIDC discovery failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return OIDCDiscovery{}, fmt.Errorf("OIDC discovery returned HTTP %d", resp.StatusCode)
	}
	body, err := ReadBounded(resp.Body, oidcMaxResponseBytes)
	if err != nil {
		return OIDCDiscovery{}, err
	}
	var doc OIDCDiscovery
	if err := json.Unmarshal(body, &doc); err != nil {
		return OIDCDiscovery{}, fmt.Errorf("invalid OIDC discovery JSON: %w", err)
	}
	if strings.TrimRight(doc.Issuer, "/") != issuer {
		return OIDCDiscovery{}, fmt.Errorf("OIDC discovery issuer %q does not match configured %q", doc.Issuer, issuer)
	}
	for _, ep := range []struct{ name, raw string }{
		{"authorization_endpoint", doc.AuthorizationEndpoint},
		{"token_endpoint", doc.TokenEndpoint},
		{"jwks_uri", doc.JWKSURI},
	} {
		if _, err := ValidateOutboundURLWithOptions(ep.raw, c.NetOpts); err != nil {
			return OIDCDiscovery{}, fmt.Errorf("invalid OIDC %s: %w", ep.name, err)
		}
	}
	c.mu.Lock()
	c.discovery[issuer] = discoveryCacheEntry{doc: doc, fetchedAt: c.now()}
	c.mu.Unlock()
	return doc, nil
}

// BuildAuthURL constructs the IdP authorization redirect URL with PKCE S256, state, and nonce.
func (c *OIDCClient) BuildAuthURL(ctx context.Context, cfg OIDCProviderConfig, state, nonce, codeChallenge string) (string, error) {
	doc, err := c.Discover(ctx, cfg.IssuerURL)
	if err != nil {
		return "", err
	}
	parsed, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	q := parsed.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", cfg.RedirectURL)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	parsed.RawQuery = q.Encode()
	return parsed.String(), nil
}

// ExchangeAndVerify exchanges the authorization code for an ID token and verifies its signature and claims.
func (c *OIDCClient) ExchangeAndVerify(ctx context.Context, cfg OIDCProviderConfig, code, codeVerifier, expectedNonce string) (OIDCClaims, error) {
	doc, err := c.Discover(ctx, cfg.IssuerURL)
	if err != nil {
		return OIDCClaims{}, err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", cfg.RedirectURL)
	form.Set("client_id", cfg.ClientID)
	form.Set("code_verifier", codeVerifier)
	if cfg.ClientSecret != "" {
		form.Set("client_secret", cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return OIDCClaims{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return OIDCClaims{}, fmt.Errorf("OIDC token exchange failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := ReadBounded(resp.Body, oidcMaxResponseBytes)
	if err != nil {
		return OIDCClaims{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return OIDCClaims{}, fmt.Errorf("OIDC token endpoint returned HTTP %d", resp.StatusCode)
	}
	var tokenResp struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil || tokenResp.IDToken == "" {
		return OIDCClaims{}, errors.New("OIDC token response missing id_token")
	}
	return c.VerifyIDToken(ctx, doc, cfg.ClientID, expectedNonce, tokenResp.IDToken)
}

// VerifyIDToken validates a compact JWT (RS256/ES256) against the provider's JWKS and expected claims.
func (c *OIDCClient) VerifyIDToken(ctx context.Context, doc OIDCDiscovery, clientID, expectedNonce, rawJWT string) (OIDCClaims, error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return OIDCClaims{}, errors.New("malformed ID token")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return OIDCClaims{}, errors.New("invalid ID token header")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return OIDCClaims{}, errors.New("invalid ID token header JSON")
	}
	if header.Alg != "RS256" && header.Alg != "ES256" {
		return OIDCClaims{}, fmt.Errorf("unsupported ID token algorithm %q", header.Alg)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return OIDCClaims{}, errors.New("invalid ID token payload")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return OIDCClaims{}, errors.New("invalid ID token signature")
	}

	pubKey, err := c.resolveKey(ctx, doc.JWKSURI, header.Kid)
	if err != nil {
		return OIDCClaims{}, err
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	digest := sha256.Sum256(signingInput)
	switch header.Alg {
	case "RS256":
		rsaPub, ok := pubKey.(*rsa.PublicKey)
		if !ok {
			return OIDCClaims{}, errors.New("JWKS key type mismatch for RS256")
		}
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], sigBytes); err != nil {
			return OIDCClaims{}, errors.New("ID token RS256 signature verification failed")
		}
	case "ES256":
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok || len(sigBytes) != 64 {
			return OIDCClaims{}, errors.New("ID token ES256 key or signature invalid")
		}
		r := new(big.Int).SetBytes(sigBytes[:32])
		s := new(big.Int).SetBytes(sigBytes[32:])
		if !ecdsa.Verify(ecPub, digest[:], r, s) {
			return OIDCClaims{}, errors.New("ID token ES256 signature verification failed")
		}
	}

	var rawClaims map[string]any
	if err := json.Unmarshal(payloadBytes, &rawClaims); err != nil {
		return OIDCClaims{}, errors.New("invalid ID token claims JSON")
	}
	iss, _ := rawClaims["iss"].(string)
	if strings.TrimRight(iss, "/") != strings.TrimRight(doc.Issuer, "/") {
		return OIDCClaims{}, errors.New("ID token issuer mismatch")
	}
	if !audienceValid(rawClaims["aud"], rawClaims["azp"], clientID) {
		return OIDCClaims{}, errors.New("ID token audience or azp mismatch")
	}
	nowUnix := c.now().Unix()
	exp, ok := numericClaim(rawClaims["exp"])
	if !ok || nowUnix > exp+60 {
		return OIDCClaims{}, errors.New("ID token expired")
	}
	if nbf, ok := numericClaim(rawClaims["nbf"]); ok && nowUnix+60 < nbf {
		return OIDCClaims{}, errors.New("ID token not yet valid")
	}
	if iat, ok := numericClaim(rawClaims["iat"]); ok && iat > nowUnix+300 {
		return OIDCClaims{}, errors.New("ID token issued in the future")
	}
	nonce, _ := rawClaims["nonce"].(string)
	if expectedNonce == "" || nonce != expectedNonce {
		return OIDCClaims{}, errors.New("ID token nonce mismatch")
	}
	sub, _ := rawClaims["sub"].(string)
	if sub == "" {
		return OIDCClaims{}, errors.New("ID token missing sub")
	}
	preferred, _ := rawClaims["preferred_username"].(string)
	email, _ := rawClaims["email"].(string)
	emailVerified, _ := rawClaims["email_verified"].(bool)

	return OIDCClaims{
		Issuer:            iss,
		Subject:           sub,
		PreferredUsername: preferred,
		Email:             email,
		EmailVerified:     emailVerified,
		Nonce:             nonce,
		Raw:               rawClaims,
	}, nil
}

func (c *OIDCClient) resolveKey(ctx context.Context, jwksURI, kid string) (crypto.PublicKey, error) {
	c.mu.Lock()
	cached, hasCache := c.jwks[jwksURI]
	c.mu.Unlock()

	now := c.now()
	if hasCache && now.Sub(cached.fetchedAt) < jwksCacheTTL {
		if key, ok := selectKey(cached.keys, kid); ok {
			return key, nil
		}
		if now.Sub(cached.fetchedAt) < jwksRefreshCooldown {
			return nil, fmt.Errorf("JWKS key %q not found", kid)
		}
	}

	keys, err := c.fetchJWKS(ctx, jwksURI)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.jwks[jwksURI] = jwksCacheEntry{keys: keys, fetchedAt: c.now()}
	c.mu.Unlock()
	key, ok := selectKey(keys, kid)
	if !ok {
		return nil, fmt.Errorf("JWKS key %q not found", kid)
	}
	return key, nil
}

func selectKey(keys []jwksKey, kid string) (crypto.PublicKey, bool) {
	if kid == "" {
		if len(keys) == 1 {
			return keys[0].key, true
		}
		return nil, false
	}
	var matched crypto.PublicKey
	count := 0
	for _, item := range keys {
		if item.kid == kid {
			matched = item.key
			count++
		}
	}
	if count != 1 {
		return nil, false
	}
	return matched, true
}

func (c *OIDCClient) fetchJWKS(ctx context.Context, jwksURI string) ([]jwksKey, error) {
	if _, err := ValidateOutboundURLWithOptions(jwksURI, c.NetOpts); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS returned HTTP %d", resp.StatusCode)
	}
	body, err := ReadBounded(resp.Body, oidcMaxResponseBytes)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			N   string `json:"n"`
			E   string `json:"e"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("invalid JWKS JSON: %w", err)
	}
	keys := make([]jwksKey, 0, len(payload.Keys))
	for _, k := range payload.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch k.Kty {
		case "RSA":
			nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
			eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 != nil || err2 != nil || len(nb) == 0 || len(eb) == 0 {
				continue
			}
			nVal := new(big.Int).SetBytes(nb)
			eBig := new(big.Int).SetBytes(eb)
			if nVal.BitLen() < 1024 || !eBig.IsInt64() {
				continue
			}
			eVal := eBig.Int64()
			if eVal < 3 || eVal > (1<<31-1) {
				continue
			}
			keys = append(keys, jwksKey{kid: k.Kid, key: &rsa.PublicKey{N: nVal, E: int(eVal)}})
		case "EC":
			if k.Crv != "P-256" {
				continue
			}
			xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
			yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if err1 != nil || err2 != nil || len(xb) == 0 || len(yb) == 0 {
				continue
			}
			xVal := new(big.Int).SetBytes(xb)
			yVal := new(big.Int).SetBytes(yb)
			curve := elliptic.P256()
			if !curve.IsOnCurve(xVal, yVal) {
				continue
			}
			keys = append(keys, jwksKey{kid: k.Kid, key: &ecdsa.PublicKey{Curve: curve, X: xVal, Y: yVal}})
		}
	}
	return keys, nil
}

func audienceValid(rawAud, rawAzp any, clientID string) bool {
	if rawAzp != nil {
		azp, ok := rawAzp.(string)
		if !ok || azp != clientID {
			return false
		}
	}
	switch v := rawAud.(type) {
	case string:
		return v == clientID
	case []any:
		found := slices.ContainsFunc(v, func(item any) bool {
			s, ok := item.(string)
			return ok && s == clientID
		})
		if !found {
			return false
		}
		if len(v) > 1 {
			azp, _ := rawAzp.(string)
			return azp == clientID
		}
		return true
	default:
		return false
	}
}

func numericClaim(raw any) (int64, bool) {
	switch v := raw.(type) {
	case float64:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	default:
		return 0, false
	}
}
