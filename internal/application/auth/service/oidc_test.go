package service

import (
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/goairix/openvpn/internal/application/auth/dto/command"
	autherr "github.com/goairix/openvpn/internal/domain/auth/errors"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authservice "github.com/goairix/openvpn/internal/domain/auth/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	authadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/auth"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	authrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/auth"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/directory"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/secretbox"
)

type stubOIDCProvider struct {
	claims authmodel.OIDCClaims
	err    error
}

func (s *stubOIDCProvider) ValidateIssuerURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return errors.New("invalid issuer")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("OIDC IssuerURL 不能包含查询参数或锚点")
	}
	return nil
}

func (s *stubOIDCProvider) ValidateRedirectURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return errors.New("invalid redirect")
	}
	return nil
}

func (s *stubOIDCProvider) GeneratePKCE() (string, string, error) {
	return "verifier-123", "challenge-123", nil
}

func (s *stubOIDCProvider) Discover(_ context.Context, issuer string) (authmodel.OIDCDiscovery, error) {
	return authmodel.OIDCDiscovery{Issuer: issuer, AuthorizationEndpoint: issuer + "/auth", TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/jwks"}, s.err
}

func (s *stubOIDCProvider) BuildAuthURL(_ context.Context, cfg authmodel.OIDCConfig, state, nonce, challenge string) (string, error) {
	return cfg.IssuerURL + "/auth?state=" + state + "&nonce=" + nonce + "&code_challenge=" + challenge, s.err
}

func (s *stubOIDCProvider) ExchangeAndVerify(context.Context, authmodel.OIDCConfig, string, string, string, string) (authmodel.OIDCClaims, error) {
	return s.claims, s.err
}

func setupOIDCTestEnv(t *testing.T, withKey bool, provider *stubOIDCProvider) (*OIDCService, *store.Store) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "oidc.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.Commit(ctx, "system", "init", func(state *domain.State, v uint64) (domain.Snapshot, error) {
		state.Users = []domain.User{
			{ID: "local:alice", Username: "alice", DisplayName: "Alice", Admin: false, Enabled: true},
		}
		state.PasswordHashes = map[string]string{"local:alice": "h"}
		return domain.Snapshot{Version: v}, nil
	}); err != nil {
		t.Fatalf("seed user: %v", err)
	}

	var box *secretbox.Box
	if withKey {
		box, _ = secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	}
	committer := uow.NewPolicyCommitter(db, func(_ *domain.State, v uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: v}, nil
	})
	cipher := sharedadapter.NewSecretCipher(box)
	clock := sharedadapter.NewSystemClock()
	ids := sharedadapter.NewCryptoIDGenerator()
	settingsRepo := authrepo.NewAuthSettingsRepository(committer, db, directory.LDAP{})
	sessSvc := NewSessionService(authrepo.NewSessionRepository(db), ids, clock)
	policySvc := authservice.NewMFAPolicyService()
	mfaSvc := NewMFAService(
		authrepo.NewMFARepository(db),
		settingsRepo,
		committer,
		authadapter.NewTOTPAdapter(),
		policySvc,
		authservice.NewLoginGuard(),
		sessSvc,
		cipher,
		ids,
		clock,
	)
	svc := NewOIDCService(settingsRepo, committer, provider, policySvc, sessSvc, mfaSvc, cipher, ids, clock)
	return svc, db
}

func TestOIDCSaveRejectsQueryFragmentAndMissingEncryptionKey(t *testing.T) {
	ctx := context.Background()
	noKeySvc, _ := setupOIDCTestEnv(t, false, &stubOIDCProvider{})

	_, err := noKeySvc.SaveConfig(ctx, "local:admin", command.OIDCConfigInput{
		Enabled:     true,
		IssuerURL:   "https://idp.example.com?foo=1",
		ClientID:    "cid",
		RedirectURL: "https://vpn.example.com/api/auth/oidc/callback",
	})
	if !errors.Is(err, autherr.ErrInvalidOIDCConfig) {
		t.Fatalf("expected ErrInvalidOIDCConfig for query param issuer, got %v", err)
	}

	_, err = noKeySvc.SaveConfig(ctx, "local:admin", command.OIDCConfigInput{
		Enabled:     true,
		IssuerURL:   "https://idp.example.com",
		ClientID:    "cid",
		RedirectURL: "https://vpn.example.com/api/auth/oidc/callback",
	})
	var de *sharederr.DomainError
	if !errors.As(err, &de) || de.Kind != sharederr.KindConflict {
		t.Fatalf("expected KindConflict without encryption key, got %v", err)
	}
}

func TestOIDCCallbackRejectsReplayAndAdminRealmForRegularUser(t *testing.T) {
	ctx := context.Background()
	provider := &stubOIDCProvider{
		claims: authmodel.OIDCClaims{
			PreferredUsername: "alice",
			Email:             "alice@example.com",
			EmailVerified:     true,
		},
	}
	svc, _ := setupOIDCTestEnv(t, true, provider)
	if _, err := svc.SaveConfig(ctx, "local:admin", command.OIDCConfigInput{
		Enabled:      true,
		DisplayName:  "Corp SSO",
		IssuerURL:    "https://idp.example.com",
		ClientID:     "cid",
		ClientSecret: "sec",
		RedirectURL:  "https://vpn.example.com/api/auth/oidc/callback",
	}); err != nil {
		t.Fatalf("save oidc: %v", err)
	}

	// 1. Personal login succeeds once, replay is rejected with invalid_state.
	startRes, err := svc.StartLogin(ctx, authmodel.RealmPersonal)
	if err != nil {
		t.Fatalf("start login: %v", err)
	}
	parsedAuth, _ := url.Parse(startRes.AuthURL)
	stateVal := parsedAuth.Query().Get("state")

	cb1 := svc.CompleteCallback(ctx, command.OIDCCallbackCommand{
		SealedTxCookie: startRes.SealedTxCookie,
		QueryState:     stateVal,
		Code:           "code-1",
		ClientIP:       "198.51.100.5",
	})
	if cb1.ErrorCode != "" || cb1.IssuedSession == nil || cb1.RedirectURL != "/" {
		t.Fatalf("expected successful personal login, got %+v", cb1)
	}

	cb2 := svc.CompleteCallback(ctx, command.OIDCCallbackCommand{
		SealedTxCookie: startRes.SealedTxCookie,
		QueryState:     stateVal,
		Code:           "code-1",
		ClientIP:       "198.51.100.5",
	})
	if cb2.ErrorCode != "invalid_state" {
		t.Fatalf("expected replay to return invalid_state, got %+v", cb2)
	}

	// 2. Non-admin user logging into admin realm is rejected with forbidden.
	adminStart, err := svc.StartLogin(ctx, authmodel.RealmAdmin)
	if err != nil {
		t.Fatalf("start admin login: %v", err)
	}
	adminURL, _ := url.Parse(adminStart.AuthURL)
	cbAdmin := svc.CompleteCallback(ctx, command.OIDCCallbackCommand{
		SealedTxCookie: adminStart.SealedTxCookie,
		QueryState:     adminURL.Query().Get("state"),
		Code:           "code-2",
		ClientIP:       "198.51.100.5",
	})
	if cbAdmin.ErrorCode != "forbidden" || cbAdmin.RedirectURL != "/admin?oidc_error=forbidden" {
		t.Fatalf("expected admin realm forbidden for regular user, got %+v", cbAdmin)
	}

	// 3. Plaintext forged tx cookie is rejected with invalid_state.
	cbForged := svc.CompleteCallback(ctx, command.OIDCCallbackCommand{
		SealedTxCookie: `{"s":"x","n":"y","v":"z","r":"personal","e":9999999999}`,
		QueryState:     "x",
		Code:           "code-3",
		ClientIP:       "198.51.100.5",
	})
	if cbForged.ErrorCode != "invalid_state" {
		t.Fatalf("expected forged plaintext cookie rejection, got %+v", cbForged)
	}
	_ = time.Now()
}
