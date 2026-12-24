package service

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/goairix/openvpn/internal/application/auth/dto/command"
	"github.com/goairix/openvpn/internal/application/auth/dto/response"
	autherr "github.com/goairix/openvpn/internal/domain/auth/errors"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authport "github.com/goairix/openvpn/internal/domain/auth/port"
	authrepo "github.com/goairix/openvpn/internal/domain/auth/repository"
	authservice "github.com/goairix/openvpn/internal/domain/auth/service"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

const oidcTxTTL = 5 * time.Minute

// OIDCService orchestrates OIDC provider configuration, discovery probes, PKCE authorization start,
// and single-use callback verification with MFA handoff.
type OIDCService struct {
	settings authrepo.AuthSettingsRepository
	uow      sharedport.PolicyUnitOfWork
	provider authport.OIDCProvider
	policy   *authservice.MFAPolicyService
	sessions *SessionService
	mfa      *MFAService
	cipher   sharedport.SecretCipher
	ids      sharedport.IDGenerator
	clock    sharedport.Clock

	mu         sync.Mutex
	usedStates map[string]int64
}

// NewOIDCService constructs an OIDCService.
func NewOIDCService(
	settings authrepo.AuthSettingsRepository,
	uow sharedport.PolicyUnitOfWork,
	provider authport.OIDCProvider,
	policy *authservice.MFAPolicyService,
	sessions *SessionService,
	mfa *MFAService,
	cipher sharedport.SecretCipher,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *OIDCService {
	return &OIDCService{
		settings:   settings,
		uow:        uow,
		provider:   provider,
		policy:     policy,
		sessions:   sessions,
		mfa:        mfa,
		cipher:     cipher,
		ids:        ids,
		clock:      clock,
		usedStates: make(map[string]int64),
	}
}

// Providers reports public login provider availability for the login screen.
func (s *OIDCService) Providers(ctx context.Context) (response.AuthProvidersResponse, error) {
	snap, err := s.settings.ReadSettings(ctx)
	if err != nil {
		return response.AuthProvidersResponse{}, err
	}
	oidcEnabled := snap.OIDC != nil && snap.OIDC.Enabled && snap.OIDC.IssuerURL != "" &&
		snap.OIDC.ClientID != "" && s.cipher != nil && s.cipher.Configured()
	displayName := "企业单点登录（OIDC）"
	if snap.OIDC != nil && strings.TrimSpace(snap.OIDC.DisplayName) != "" {
		displayName = strings.TrimSpace(snap.OIDC.DisplayName)
	}
	return response.AuthProvidersResponse{
		LDAPEnabled:     snap.LDAPConfigured,
		OIDCEnabled:     oidcEnabled,
		OIDCDisplayName: displayName,
	}, nil
}

// ReadConfig returns sanitized OIDC provider settings without exposing ClientSecret.
func (s *OIDCService) ReadConfig(ctx context.Context) (response.OIDCConfigResponse, error) {
	snap, err := s.settings.ReadSettings(ctx)
	if err != nil {
		return response.OIDCConfigResponse{}, err
	}
	var cfg authmodel.OIDCConfig
	if snap.OIDC != nil {
		cfg = *snap.OIDC
	}
	hasSecret := cfg.EncryptedClientSecret != ""
	cfg.EncryptedClientSecret = ""
	return response.OIDCConfigResponse{
		Config:               cfg,
		HasClientSecret:      hasSecret,
		EncryptionConfigured: s.cipher != nil && s.cipher.Configured(),
	}, nil
}

// SaveConfig validates, encrypts ClientSecret, and atomically persists OIDC settings.
func (s *OIDCService) SaveConfig(
	ctx context.Context,
	actorID string,
	in command.OIDCConfigInput,
) (response.OIDCConfigResponse, error) {
	cfg, err := s.validateAndPrepareConfig(ctx, in)
	if err != nil {
		return response.OIDCConfigResponse{}, err
	}
	if err := s.uow.WithinPolicyTx(ctx, actorID, "oidc.configure", func(txCtx context.Context) error {
		return s.settings.SaveOIDCConfig(txCtx, cfg)
	}); err != nil {
		return response.OIDCConfigResponse{}, err
	}
	return s.ReadConfig(ctx)
}

// TestConfig validates input and fetches the remote OIDC discovery document.
func (s *OIDCService) TestConfig(
	ctx context.Context,
	in command.OIDCConfigInput,
) (authmodel.OIDCDiscovery, error) {
	cfg, err := s.validateAndPrepareConfig(ctx, in)
	if err != nil {
		return authmodel.OIDCDiscovery{}, err
	}
	if cfg.IssuerURL == "" {
		return authmodel.OIDCDiscovery{}, autherr.ErrInvalidOIDCConfig.WithMessage("请填写 IssuerURL")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	doc, err := s.provider.Discover(probeCtx, cfg.IssuerURL)
	if err != nil {
		return authmodel.OIDCDiscovery{}, autherr.ErrOIDCDiscoveryFailed.WithMessageWrap(err.Error(), err)
	}
	return doc, nil
}

// StartLogin initiates a PKCE/State/Nonce OIDC login transaction and seals it for the browser cookie.
func (s *OIDCService) StartLogin(ctx context.Context, realm authmodel.SessionRealm) (response.OIDCStartResult, error) {
	if realm == "" {
		realm = authmodel.RealmPersonal
	}
	if !realm.Valid() {
		return response.OIDCStartResult{}, autherr.ErrUnknownRealm
	}
	if s.cipher == nil || !s.cipher.Configured() {
		return response.OIDCStartResult{Realm: realm}, autherr.ErrEncryptionRequired
	}
	snap, err := s.settings.ReadSettings(ctx)
	if err != nil || snap.OIDC == nil || !snap.OIDC.Enabled {
		return response.OIDCStartResult{Realm: realm}, autherr.ErrInvalidOIDCConfig.WithMessage("OIDC 登录未启用")
	}
	stateVal, err := s.ids.NewHex(16)
	if err != nil {
		return response.OIDCStartResult{Realm: realm}, err
	}
	nonceVal, err := s.ids.NewHex(16)
	if err != nil {
		return response.OIDCStartResult{Realm: realm}, err
	}
	verifier, challenge, err := s.provider.GeneratePKCE()
	if err != nil {
		return response.OIDCStartResult{Realm: realm}, err
	}
	txPayload, err := json.Marshal(authmodel.OIDCTransaction{
		State:     stateVal,
		Nonce:     nonceVal,
		Verifier:  verifier,
		Realm:     string(realm),
		ExpiresAt: s.clock.Now().UTC().Add(oidcTxTTL).Unix(),
	})
	if err != nil {
		return response.OIDCStartResult{Realm: realm}, err
	}
	sealed, err := s.cipher.Encrypt(string(txPayload))
	if err != nil {
		return response.OIDCStartResult{Realm: realm}, err
	}
	authCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	authURL, err := s.provider.BuildAuthURL(authCtx, *snap.OIDC, stateVal, nonceVal, challenge)
	if err != nil {
		return response.OIDCStartResult{Realm: realm}, err
	}
	return response.OIDCStartResult{
		AuthURL:        authURL,
		SealedTxCookie: sealed,
		MaxAgeSeconds:  int(oidcTxTTL.Seconds()),
		Realm:          realm,
	}, nil
}

// CompleteCallback verifies the sealed transaction cookie, exchanges the authorization code,
// matches a unique account, and issues either an MFA handoff challenge or an authenticated session.
func (s *OIDCService) CompleteCallback(ctx context.Context, cmd command.OIDCCallbackCommand) response.OIDCCallbackResult {
	failRedirect := func(realm authmodel.SessionRealm, code string) response.OIDCCallbackResult {
		if !realm.Valid() {
			realm = authmodel.RealmPersonal
		}
		return response.OIDCCallbackResult{
			RedirectURL: realm.HomePath() + "?oidc_error=" + code,
			Realm:       realm,
			ErrorCode:   code,
		}
	}

	if s.cipher == nil || !s.cipher.Configured() {
		return failRedirect(authmodel.RealmPersonal, "unavailable")
	}
	if !s.cipher.IsEncrypted(cmd.SealedTxCookie) {
		return failRedirect(authmodel.RealmPersonal, "invalid_state")
	}
	plainTx, err := s.cipher.Decrypt(cmd.SealedTxCookie)
	if err != nil {
		return failRedirect(authmodel.RealmPersonal, "invalid_state")
	}
	var tx authmodel.OIDCTransaction
	if err := json.Unmarshal([]byte(plainTx), &tx); err != nil {
		return failRedirect(authmodel.RealmPersonal, "invalid_state")
	}
	realm := authmodel.SessionRealm(tx.Realm)
	if !realm.Valid() {
		realm = authmodel.RealmPersonal
	}
	now := s.clock.Now().UTC()
	if now.Unix() > tx.ExpiresAt || tx.State == "" || tx.Nonce == "" || tx.Verifier == "" ||
		subtle.ConstantTimeCompare([]byte(cmd.QueryState), []byte(tx.State)) != 1 ||
		!s.consumeStateOnce(tx.State, tx.ExpiresAt, now) {
		return failRedirect(realm, "invalid_state")
	}
	code := strings.TrimSpace(cmd.Code)
	if code == "" {
		return failRedirect(realm, "auth_failed")
	}

	snap, err := s.settings.ReadSettings(ctx)
	if err != nil || snap.OIDC == nil || !snap.OIDC.Enabled {
		return failRedirect(realm, "unavailable")
	}
	clientSecret := ""
	if snap.OIDC.EncryptedClientSecret != "" {
		clientSecret, err = s.cipher.Decrypt(snap.OIDC.EncryptedClientSecret)
		if err != nil {
			return failRedirect(realm, "unavailable")
		}
	}
	exchCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	claims, err := s.provider.ExchangeAndVerify(exchCtx, *snap.OIDC, clientSecret, code, tx.Verifier, tx.Nonce)
	if err != nil {
		return failRedirect(realm, "token_failed")
	}
	if snap.OIDC.UsernameClaim == "email" && !claims.EmailVerified {
		return failRedirect(realm, "email_unverified")
	}
	identity := strings.TrimSpace(claims.ClaimString(snap.OIDC.UsernameClaim))
	if identity == "" {
		return failRedirect(realm, "no_match")
	}

	users, err := s.settings.ListOIDCUsers(ctx)
	if err != nil {
		return failRedirect(realm, "unavailable")
	}
	user, matchErr := s.policy.MatchOIDCUser(users, identity, snap.OIDC.AllowedSources)
	if matchErr != "" {
		return failRedirect(realm, matchErr)
	}
	if realm == authmodel.RealmAdmin && !user.Admin {
		return failRedirect(realm, "forbidden")
	}

	mfaEnabled, mfaErr := s.mfa.IsEnabled(ctx, user.ID)
	if mfaErr != nil {
		return failRedirect(realm, "unavailable")
	}
	if mfaEnabled {
		chalToken, err := s.mfa.IssueChallenge(ctx, realm, user.ID, cmd.ClientIP)
		if err != nil {
			return failRedirect(realm, "unavailable")
		}
		return response.OIDCCallbackResult{
			RedirectURL:        realm.HomePath() + "?mfa=1",
			Realm:              realm,
			MFAChallengeToken:  chalToken,
			MFAChallengeMaxAge: int(MFAChallengeTTL.Seconds()),
		}
	}

	issued, err := s.sessions.Issue(ctx, realm, user.ID, user.PasswordHash)
	if err != nil {
		return failRedirect(realm, "unavailable")
	}
	_ = s.settings.RecordAudit(ctx, user.ID, "oidc.login")
	return response.OIDCCallbackResult{
		RedirectURL:   realm.HomePath(),
		Realm:         realm,
		IssuedSession: &issued,
	}
}

func (s *OIDCService) validateAndPrepareConfig(ctx context.Context, in command.OIDCConfigInput) (authmodel.OIDCConfig, error) {
	snap, err := s.settings.ReadSettings(ctx)
	if err != nil {
		return authmodel.OIDCConfig{}, err
	}
	cfg := authmodel.OIDCConfig{
		Enabled:        in.Enabled,
		DisplayName:    strings.TrimSpace(in.DisplayName),
		IssuerURL:      strings.TrimRight(strings.TrimSpace(in.IssuerURL), "/"),
		ClientID:       strings.TrimSpace(in.ClientID),
		RedirectURL:    strings.TrimSpace(in.RedirectURL),
		UsernameClaim:  strings.TrimSpace(in.UsernameClaim),
		AllowedSources: normalizeUniqueStrings(in.AllowedSources),
		Scopes:         normalizeUniqueStrings(in.Scopes),
	}
	if cfg.UsernameClaim == "" {
		cfg.UsernameClaim = "preferred_username"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	if cfg.IssuerURL != "" {
		if err := s.provider.ValidateIssuerURL(cfg.IssuerURL); err != nil {
			return authmodel.OIDCConfig{}, autherr.ErrInvalidOIDCConfig.WithMessageWrap("OIDC IssuerURL 无效："+err.Error(), err)
		}
	}
	if cfg.Enabled {
		if s.cipher == nil || !s.cipher.Configured() {
			return authmodel.OIDCConfig{}, autherr.ErrEncryptionRequired.WithMessage("启用 OIDC 登录前必须先配置静态加密主密钥（-encryption-key-file）")
		}
		if cfg.IssuerURL == "" || cfg.ClientID == "" || cfg.RedirectURL == "" {
			return authmodel.OIDCConfig{}, autherr.ErrInvalidOIDCConfig.WithMessage("启用 OIDC 时必须填写 IssuerURL、ClientID 和 RedirectURL")
		}
		if err := s.provider.ValidateRedirectURL(cfg.RedirectURL); err != nil {
			return authmodel.OIDCConfig{}, autherr.ErrInvalidOIDCConfig.WithMessageWrap("OIDC RedirectURL 无效："+err.Error(), err)
		}
	}

	if in.ClientSecret != "" {
		if s.cipher == nil || !s.cipher.Configured() {
			return authmodel.OIDCConfig{}, autherr.ErrEncryptionRequired.WithMessage("保存 OIDC ClientSecret 必须先配置静态加密主密钥（-encryption-key-file）")
		}
		enc, err := s.cipher.Encrypt(in.ClientSecret)
		if err != nil {
			return authmodel.OIDCConfig{}, err
		}
		cfg.EncryptedClientSecret = enc
	} else if snap.OIDC != nil && snap.OIDC.EncryptedClientSecret != "" {
		if cfg.IssuerURL != snap.OIDC.IssuerURL || cfg.ClientID != snap.OIDC.ClientID {
			return authmodel.OIDCConfig{}, autherr.ErrOIDCSecretResetNeed
		}
		cfg.EncryptedClientSecret = snap.OIDC.EncryptedClientSecret
	}
	return cfg, nil
}

func (s *OIDCService) consumeStateOnce(state string, expiresAt int64, now time.Time) bool {
	if state == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	nowUnix := now.Unix()
	if _, seen := s.usedStates[state]; seen {
		return false
	}
	if len(s.usedStates) >= 4096 {
		for k, exp := range s.usedStates {
			if exp <= nowUnix {
				delete(s.usedStates, k)
			}
		}
		if len(s.usedStates) >= 4096 {
			var oldestKey string
			var oldestExp int64
			for k, exp := range s.usedStates {
				if oldestKey == "" || exp < oldestExp {
					oldestKey, oldestExp = k, exp
				}
			}
			if oldestKey != "" {
				delete(s.usedStates, oldestKey)
			}
		}
	}
	s.usedStates[state] = expiresAt
	return true
}

func normalizeUniqueStrings(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item != "" && !slices.Contains(out, item) {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
