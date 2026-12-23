package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestOIDCDiscoveryExchangeAndRS256Verification(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signJWT := func(claims map[string]any, kid string) string {
		h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid})
		p, _ := json.Marshal(claims)
		unsigned := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
		sum := sha256.Sum256([]byte(unsigned))
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	var srv *httptest.Server
	var expectedVerifier string
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(OIDCDiscovery{
				Issuer:                srv.URL,
				AuthorizationEndpoint: srv.URL + "/authorize",
				TokenEndpoint:         srv.URL + "/token",
				JWKSURI:               srv.URL + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{
					"kty": "RSA",
					"kid": "k1",
					"use": "sig",
					"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
				}},
			})
		case "/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", 400)
				return
			}
			if r.Form.Get("code_verifier") != expectedVerifier {
				http.Error(w, "bad pkce", 400)
				return
			}
			tok := signJWT(map[string]any{
				"iss":                srv.URL,
				"sub":                "sub-123",
				"aud":                "vpn-client",
				"nonce":              "nonce-xyz",
				"preferred_username": "alice",
				"email":              "alice@example.com",
				"email_verified":     true,
				"exp":                time.Now().Add(5 * time.Minute).Unix(),
				"iat":                time.Now().Unix(),
			}, "k1")
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": tok})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewOIDCClient(NetGuardOptions{
		AllowPrivate:  true,
		AllowLoopback: true,
		TLSConfig:     srv.Client().Transport.(*http.Transport).TLSClientConfig,
	})
	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	expectedVerifier = verifier

	cfg := OIDCProviderConfig{
		IssuerURL:    srv.URL,
		ClientID:     "vpn-client",
		ClientSecret: "secret-123",
		RedirectURL:  "https://vpn.example.com/api/auth/oidc/callback",
	}
	authURL, err := client.BuildAuthURL(context.Background(), cfg, "state-1", "nonce-xyz", challenge)
	if err != nil || authURL == "" {
		t.Fatalf("BuildAuthURL: %q %v", authURL, err)
	}

	claims, err := client.ExchangeAndVerify(context.Background(), cfg, "auth-code", verifier, "nonce-xyz")
	if err != nil {
		t.Fatalf("ExchangeAndVerify: %v", err)
	}
	if claims.PreferredUsername != "alice" || !claims.EmailVerified {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// Wrong nonce must fail.
	if _, err := client.ExchangeAndVerify(context.Background(), cfg, "auth-code", verifier, "wrong-nonce"); err == nil {
		t.Fatal("accepted mismatched nonce")
	}

	// Single-value aud with mismatched azp must fail (OIDC Core 3.1.3.7).
	if audienceValid("vpn-client", "other-client", "vpn-client") {
		t.Fatal("accepted mismatched azp on single-value aud")
	}
	if !audienceValid("vpn-client", "vpn-client", "vpn-client") {
		t.Fatal("rejected matching azp on single-value aud")
	}
	// Discover must reject query/fragment in issuerURL.
	if _, err := client.Discover(context.Background(), srv.URL+"?x=1"); err == nil {
		t.Fatal("accepted issuerURL with query")
	}
}
