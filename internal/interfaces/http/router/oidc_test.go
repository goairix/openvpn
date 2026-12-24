package router_test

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
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
)

func TestOIDCLoginFlowAmbiguityAndMFAHandoff(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "oidc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	service := application.New(db)
	if err := service.BootstrapAdmin(ctx, "admin", "admin-password"); err != nil {
		t.Fatal(err)
	}
	alice, err := service.CreateAccount(ctx, "local:admin", "alice", "Alice", "alice-password")
	if err != nil {
		t.Fatal(err)
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	nextUsername := "alice"
	nextNonce := ""
	var idp *httptest.Server
	idp = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(auth.OIDCDiscovery{
				Issuer:                idp.URL,
				AuthorizationEndpoint: idp.URL + "/authorize",
				TokenEndpoint:         idp.URL + "/token",
				JWKSURI:               idp.URL + "/jwks",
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
			h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1"})
			p, _ := json.Marshal(map[string]any{
				"iss":                idp.URL,
				"sub":                "sub-" + nextUsername,
				"aud":                "ovpn-client",
				"nonce":              nextNonce,
				"preferred_username": nextUsername,
				"email":              nextUsername + "@example.com",
				"email_verified":     true,
				"exp":                time.Now().Add(5 * time.Minute).Unix(),
				"iat":                time.Now().Unix(),
			})
			unsigned := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
			sum := sha256.Sum256([]byte(unsigned))
			sig, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
			tok := unsigned + "." + base64.RawURLEncoding.EncodeToString(sig)
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": tok})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	box := testSecretBox(t)
	oidcClient := auth.NewOIDCClient(auth.NetGuardOptions{
		AllowPrivate:  true,
		AllowLoopback: true,
		TLSConfig:     idp.Client().Transport.(*http.Transport).TLSClientConfig,
	})
	handler := New(Options{DB: service, SecretBox: box, OIDCClient: oidcClient})

	// Configure OIDC via SuperAdmin API.
	loginReq := httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{"Username":"admin","Password":"admin-password"}`))
	loginReq.Header.Set("X-Session-Realm", "admin")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	var loginOut struct{ CSRF string }
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginOut)
	adminCookie := loginRec.Result().Cookies()[0]

	cfgPayload, _ := json.Marshal(map[string]any{
		"Enabled":      true,
		"DisplayName":  "公司 SSO",
		"IssuerURL":    idp.URL,
		"ClientID":     "ovpn-client",
		"ClientSecret": "top-secret",
		"RedirectURL":  idp.URL + "/callback",
	})
	saveReq := httptest.NewRequest(http.MethodPut, "/api/auth/oidc", strings.NewReader(string(cfgPayload)))
	saveReq.Header.Set("X-Session-Realm", "admin")
	saveReq.Header.Set("X-CSRF-Token", loginOut.CSRF)
	saveReq.AddCookie(adminCookie)
	saveRec := httptest.NewRecorder()
	handler.ServeHTTP(saveRec, saveReq)
	if saveRec.Code != http.StatusOK {
		t.Fatalf("save OIDC: %d %s", saveRec.Code, saveRec.Body.String())
	}

	// Public providers endpoint reports OIDC enabled.
	provRec := httptest.NewRecorder()
	handler.ServeHTTP(provRec, httptest.NewRequest(http.MethodGet, "/api/auth/providers", nil))
	if provRec.Code != http.StatusOK || !strings.Contains(provRec.Body.String(), `"OIDCEnabled":true`) {
		t.Fatalf("unexpected providers response: %d %s", provRec.Code, provRec.Body.String())
	}

	// Start OIDC flow -> sets SameSite=Lax tx cookie and redirects to IdP.
	runOIDCFlow := func(realm string) *httptest.ResponseRecorder {
		startRec := httptest.NewRecorder()
		handler.ServeHTTP(startRec, httptest.NewRequest(http.MethodGet, "/api/auth/oidc/start?realm="+realm, nil))
		if startRec.Code != http.StatusFound {
			t.Fatalf("oidc start: %d %s", startRec.Code, startRec.Body.String())
		}
		var txCookie *http.Cookie
		for _, c := range startRec.Result().Cookies() {
			if c.Name == oidcTxCookie {
				txCookie = c
			}
		}
		if txCookie == nil || txCookie.SameSite != http.SameSiteLaxMode {
			t.Fatalf("expected SameSite=Lax oidc tx cookie, got %+v", txCookie)
		}
		loc, _ := url.Parse(startRec.Header().Get("Location"))
		stateVal := loc.Query().Get("state")
		nextNonce = loc.Query().Get("nonce")

		cbReq := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?code=ok&state="+url.QueryEscape(stateVal), nil)
		cbReq.AddCookie(txCookie)
		cbRec := httptest.NewRecorder()
		handler.ServeHTTP(cbRec, cbReq)
		return cbRec
	}

	// 1. Clean single match for alice logs into personal portal and sets session cookie.
	cbRec := runOIDCFlow("personal")
	if cbRec.Code != http.StatusFound || cbRec.Header().Get("Location") != "/" {
		t.Fatalf("expected redirect to '/', got %d %q", cbRec.Code, cbRec.Header().Get("Location"))
	}
	var personalCookie *http.Cookie
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == personalRealm.CookieName() && c.Value != "" {
			personalCookie = c
		}
	}
	if personalCookie == nil {
		t.Fatal("expected personal session cookie from OIDC callback")
	}
	meReq := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	meReq.Header.Set("X-Session-Realm", "personal")
	meReq.AddCookie(personalCookie)
	meRec := httptest.NewRecorder()
	handler.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("OIDC session /api/me failed: %d %s", meRec.Code, meRec.Body.String())
	}

	// 2. When alice has 2FA enabled, OIDC callback hands off via HttpOnly challenge cookie and redirects to /?mfa=1.
	encSecret, _ := box.Encrypt("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	if err := db.ActivateMFA(ctx, alice.ID, encSecret, []string{"h1"}, 0, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	mfaCB := runOIDCFlow("personal")
	if mfaCB.Code != http.StatusFound || mfaCB.Header().Get("Location") != "/?mfa=1" {
		t.Fatalf("expected /?mfa=1 redirect, got %d %q", mfaCB.Code, mfaCB.Header().Get("Location"))
	}
	hasChal := false
	for _, c := range mfaCB.Result().Cookies() {
		if c.Name == mfaChallengeCookie && c.Value != "" && c.HttpOnly && c.SameSite == http.SameSiteLaxMode {
			hasChal = true
		}
	}
	if !hasChal {
		t.Fatal("expected HttpOnly SameSite=Lax MFA challenge cookie on OIDC -> 2FA handoff")
	}

	// 3. Ambiguous username across local and LDAP is rejected with oidc_error=ambiguous,
	// even when the LDAP account is disabled (must not fail over to local account).
	if err := service.Update(ctx, "test", "seed.collision", func(s *domain.State) error {
		s.Users = append(s.Users, domain.User{ID: "directory:ldap:dup", Username: "alice", DisplayName: "LDAP Alice", Source: "ldap", ExternalID: "dup", Enabled: false, SourceDisabled: true})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ambigCB := runOIDCFlow("personal")
	if ambigCB.Code != http.StatusFound || ambigCB.Header().Get("Location") != "/?oidc_error=ambiguous" {
		t.Fatalf("expected /?oidc_error=ambiguous even with disabled colliding LDAP account, got %d %q", ambigCB.Code, ambigCB.Header().Get("Location"))
	}

	// 4. Plaintext (unencrypted) openvpn_oidc_tx cookie MUST be rejected (AEAD bypass regression test).
	forgedReq := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?code=ok&state=forged", nil)
	forgedReq.AddCookie(&http.Cookie{
		Name:  oidcTxCookie,
		Value: `{"s":"forged","n":"","v":"v","r":"admin","e":9999999999}`,
	})
	forgedRec := httptest.NewRecorder()
	handler.ServeHTTP(forgedRec, forgedReq)
	if forgedRec.Code != http.StatusFound || forgedRec.Header().Get("Location") != "/?oidc_error=invalid_state" {
		t.Fatalf("plaintext forged OIDC tx cookie was not rejected: %d %q", forgedRec.Code, forgedRec.Header().Get("Location"))
	}

	// 5. Replaying a consumed OIDC tx cookie/state must be rejected without invoking IdP again.
	startRec := httptest.NewRecorder()
	handler.ServeHTTP(startRec, httptest.NewRequest(http.MethodGet, "/api/auth/oidc/start?realm=personal", nil))
	var txCookie *http.Cookie
	for _, c := range startRec.Result().Cookies() {
		if c.Name == oidcTxCookie {
			txCookie = c
		}
	}
	loc, _ := url.Parse(startRec.Header().Get("Location"))
	stateVal := loc.Query().Get("state")
	nextNonce = loc.Query().Get("nonce")
	replayReq1 := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?code=ok&state="+url.QueryEscape(stateVal), nil)
	replayReq1.AddCookie(txCookie)
	handler.ServeHTTP(httptest.NewRecorder(), replayReq1)
	replayReq2 := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?code=ok&state="+url.QueryEscape(stateVal), nil)
	replayReq2.AddCookie(txCookie)
	replayRec2 := httptest.NewRecorder()
	handler.ServeHTTP(replayRec2, replayReq2)
	if replayRec2.Code != http.StatusFound || replayRec2.Header().Get("Location") != "/?oidc_error=invalid_state" {
		t.Fatalf("replayed OIDC tx cookie was not rejected: %d %q", replayRec2.Code, replayRec2.Header().Get("Location"))
	}
}
