package admin

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/auth"
	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/secretbox"
)

const (
	oidcTxCookie = "openvpn_oidc_tx"
	oidcTxTTL    = 5 * time.Minute
)

type oidcTransaction struct {
	State     string `json:"s"`
	Nonce     string `json:"n"`
	Verifier  string `json:"v"`
	Realm     string `json:"r"`
	ExpiresAt int64  `json:"e"`
}

func (a *app) authProviders(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	ldapRaw, _ := a.ldapSettingsRaw(r.Context())
	oidcEnabled := state.OIDC != nil && state.OIDC.Enabled && state.OIDC.IssuerURL != "" && state.OIDC.ClientID != "" && a.options.SecretBox != nil
	displayName := "企业单点登录（OIDC）"
	if state.OIDC != nil && strings.TrimSpace(state.OIDC.DisplayName) != "" {
		displayName = strings.TrimSpace(state.OIDC.DisplayName)
	}
	write(w, 200, map[string]any{
		"LDAPEnabled":     ldapRaw.URL != "",
		"OIDCEnabled":     oidcEnabled,
		"OIDCDisplayName": displayName,
	})
}

func (a *app) readOIDC(w http.ResponseWriter, r *http.Request) {
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	var cfg domain.OIDCConfig
	if state.OIDC != nil {
		cfg = *state.OIDC
	}
	hasSecret := cfg.EncryptedClientSecret != ""
	cfg.EncryptedClientSecret = ""
	write(w, 200, map[string]any{
		"Config":               cfg,
		"HasClientSecret":      hasSecret,
		"EncryptionConfigured": a.options.SecretBox != nil,
	})
}

type oidcInputPayload struct {
	Enabled        bool
	DisplayName    string
	IssuerURL      string
	ClientID       string
	ClientSecret   string
	RedirectURL    string
	Scopes         []string
	UsernameClaim  string
	AllowedSources []string
}

func (a *app) parseOIDCInput(w http.ResponseWriter, r *http.Request) (domain.OIDCConfig, string, bool) {
	var in oidcInputPayload
	if !decode(w, r, &in) {
		return domain.OIDCConfig{}, "", false
	}
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return domain.OIDCConfig{}, "", false
	}
	cfg := domain.OIDCConfig{
		Enabled:        in.Enabled,
		DisplayName:    strings.TrimSpace(in.DisplayName),
		IssuerURL:      strings.TrimRight(strings.TrimSpace(in.IssuerURL), "/"),
		ClientID:       strings.TrimSpace(in.ClientID),
		RedirectURL:    strings.TrimSpace(in.RedirectURL),
		UsernameClaim:  strings.TrimSpace(in.UsernameClaim),
		AllowedSources: normalizeStringSlice(in.AllowedSources),
		Scopes:         normalizeStringSlice(in.Scopes),
	}
	if cfg.UsernameClaim == "" {
		cfg.UsernameClaim = "preferred_username"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	if cfg.IssuerURL != "" {
		if parsed, err := auth.ValidateOutboundURLWithOptions(cfg.IssuerURL, a.oidcClient.NetOpts); err != nil {
			fail(w, 400, errors.New("OIDC IssuerURL 无效："+err.Error()))
			return domain.OIDCConfig{}, "", false
		} else if parsed.RawQuery != "" || parsed.Fragment != "" {
			fail(w, 400, errors.New("OIDC IssuerURL 不能包含查询参数或锚点"))
			return domain.OIDCConfig{}, "", false
		}
	}
	if cfg.Enabled {
		if a.options.SecretBox == nil {
			fail(w, http.StatusConflict, errors.New("启用 OIDC 登录前必须先配置静态加密主密钥（-encryption-key-file）"))
			return domain.OIDCConfig{}, "", false
		}
		if cfg.IssuerURL == "" || cfg.ClientID == "" || cfg.RedirectURL == "" {
			fail(w, 400, errors.New("启用 OIDC 时必须填写 IssuerURL、ClientID 和 RedirectURL"))
			return domain.OIDCConfig{}, "", false
		}
		if _, err := auth.ValidateOutboundURLWithOptions(cfg.RedirectURL, a.oidcClient.NetOpts); err != nil {
			fail(w, 400, errors.New("OIDC RedirectURL 无效："+err.Error()))
			return domain.OIDCConfig{}, "", false
		}
	}

	plainSecret := in.ClientSecret
	if plainSecret != "" {
		if a.options.SecretBox == nil {
			fail(w, http.StatusConflict, errors.New("保存 OIDC ClientSecret 必须先配置静态加密主密钥（-encryption-key-file）"))
			return domain.OIDCConfig{}, "", false
		}
		enc, err := a.options.SecretBox.Encrypt(plainSecret)
		if err != nil {
			fail(w, 500, err)
			return domain.OIDCConfig{}, "", false
		}
		cfg.EncryptedClientSecret = enc
	} else if state.OIDC != nil && state.OIDC.EncryptedClientSecret != "" {
		if cfg.IssuerURL != state.OIDC.IssuerURL || cfg.ClientID != state.OIDC.ClientID {
			fail(w, 400, errors.New("修改 OIDC IssuerURL 或 ClientID 时请重新填写 ClientSecret"))
			return domain.OIDCConfig{}, "", false
		}
		cfg.EncryptedClientSecret = state.OIDC.EncryptedClientSecret
		if a.options.SecretBox != nil && secretbox.IsEncrypted(cfg.EncryptedClientSecret) {
			if dec, err := a.options.SecretBox.Decrypt(cfg.EncryptedClientSecret); err == nil {
				plainSecret = dec
			}
		}
	}
	return cfg, plainSecret, true
}

func (a *app) saveOIDC(w http.ResponseWriter, r *http.Request) {
	cfg, _, ok := a.parseOIDCInput(w, r)
	if !ok {
		return
	}
	if err := a.options.DB.Update(r.Context(), principal(r).ID, "oidc.configure", func(s *domain.State) error {
		copyCfg := cfg
		s.OIDC = &copyCfg
		return nil
	}); err != nil {
		fail(w, 500, err)
		return
	}
	a.readOIDC(w, r)
}

func (a *app) testOIDC(w http.ResponseWriter, r *http.Request) {
	cfg, _, ok := a.parseOIDCInput(w, r)
	if !ok {
		return
	}
	if cfg.IssuerURL == "" {
		fail(w, 400, errors.New("请填写 IssuerURL"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	doc, err := a.oidcClient.Discover(ctx, cfg.IssuerURL)
	if err != nil {
		fail(w, 502, err)
		return
	}
	write(w, 200, doc)
}

func oidcRedirectHome(realm sessionRealm) string {
	if realm == adminRealm {
		return "/admin"
	}
	return "/"
}

func oidcRedirectError(w http.ResponseWriter, r *http.Request, realm sessionRealm, code string) {
	target := oidcRedirectHome(realm) + "?oidc_error=" + code
	http.Redirect(w, r, target, http.StatusFound)
}

func (a *app) consumeOIDCStateOnce(state string, expiresAt int64, now time.Time) bool {
	if state == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.oidcUsedStates == nil {
		a.oidcUsedStates = make(map[string]int64)
	}
	nowUnix := now.Unix()
	if _, seen := a.oidcUsedStates[state]; seen {
		return false
	}
	if len(a.oidcUsedStates) >= 4096 {
		for k, exp := range a.oidcUsedStates {
			if exp <= nowUnix {
				delete(a.oidcUsedStates, k)
			}
		}
		if len(a.oidcUsedStates) >= 4096 {
			var oldestKey string
			var oldestExp int64
			for k, exp := range a.oidcUsedStates {
				if oldestKey == "" || exp < oldestExp {
					oldestKey, oldestExp = k, exp
				}
			}
			if oldestKey != "" {
				delete(a.oidcUsedStates, oldestKey)
			}
		}
	}
	a.oidcUsedStates[state] = expiresAt
	return true
}

func (a *app) oidcStart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	realm := sessionRealm(r.URL.Query().Get("realm"))
	if realm == "" {
		realm = personalRealm
	}
	if realm != personalRealm && realm != adminRealm {
		fail(w, 400, errors.New("未知的登录端"))
		return
	}
	if a.options.SecretBox == nil {
		oidcRedirectError(w, r, realm, "unavailable")
		return
	}
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		oidcRedirectError(w, r, realm, "unavailable")
		return
	}
	if state.OIDC == nil || !state.OIDC.Enabled {
		oidcRedirectError(w, r, realm, "unavailable")
		return
	}
	stateVal, err := identifier()
	if err != nil {
		oidcRedirectError(w, r, realm, "unavailable")
		return
	}
	nonceVal, err := identifier()
	if err != nil {
		oidcRedirectError(w, r, realm, "unavailable")
		return
	}
	verifier, challenge, err := auth.GeneratePKCE()
	if err != nil {
		oidcRedirectError(w, r, realm, "unavailable")
		return
	}
	txPayload, err := json.Marshal(oidcTransaction{
		State:     stateVal,
		Nonce:     nonceVal,
		Verifier:  verifier,
		Realm:     string(realm),
		ExpiresAt: time.Now().UTC().Add(oidcTxTTL).Unix(),
	})
	if err != nil {
		oidcRedirectError(w, r, realm, "unavailable")
		return
	}
	sealed, err := a.options.SecretBox.Encrypt(string(txPayload))
	if err != nil {
		oidcRedirectError(w, r, realm, "unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	authURL, err := a.oidcClient.BuildAuthURL(ctx, auth.OIDCProviderConfig{
		IssuerURL:   state.OIDC.IssuerURL,
		ClientID:    state.OIDC.ClientID,
		RedirectURL: state.OIDC.RedirectURL,
		Scopes:      state.OIDC.Scopes,
	}, stateVal, nonceVal, challenge)
	if err != nil {
		oidcRedirectError(w, r, realm, "unavailable")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oidcTxCookie,
		Value:    sealed,
		Path:     "/",
		MaxAge:   int(oidcTxTTL.Seconds()),
		HttpOnly: true,
		Secure:   a.options.SecureCookie,
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (a *app) oidcCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Always clear the single-use OIDC transaction cookie immediately.
	http.SetCookie(w, &http.Cookie{
		Name:     oidcTxCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   a.options.SecureCookie,
		SameSite: http.SameSiteLaxMode,
	})
	if a.options.SecretBox == nil {
		oidcRedirectError(w, r, personalRealm, "unavailable")
		return
	}
	txCookie, err := r.Cookie(oidcTxCookie)
	if err != nil || !secretbox.IsEncrypted(txCookie.Value) {
		oidcRedirectError(w, r, personalRealm, "invalid_state")
		return
	}
	plainTx, err := a.options.SecretBox.Decrypt(txCookie.Value)
	if err != nil {
		oidcRedirectError(w, r, personalRealm, "invalid_state")
		return
	}
	var tx oidcTransaction
	if err := json.Unmarshal([]byte(plainTx), &tx); err != nil {
		oidcRedirectError(w, r, personalRealm, "invalid_state")
		return
	}
	realm := sessionRealm(tx.Realm)
	if realm != personalRealm && realm != adminRealm {
		realm = personalRealm
	}
	queryState := r.URL.Query().Get("state")
	now := time.Now().UTC()
	if now.Unix() > tx.ExpiresAt || tx.State == "" || tx.Nonce == "" || tx.Verifier == "" ||
		subtle.ConstantTimeCompare([]byte(queryState), []byte(tx.State)) != 1 ||
		!a.consumeOIDCStateOnce(tx.State, tx.ExpiresAt, now) {
		oidcRedirectError(w, r, realm, "invalid_state")
		return
	}
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		oidcRedirectError(w, r, realm, "auth_failed")
		return
	}

	state, err := a.options.DB.State(r.Context())
	if err != nil || state.OIDC == nil || !state.OIDC.Enabled {
		oidcRedirectError(w, r, realm, "unavailable")
		return
	}
	clientSecret := ""
	if state.OIDC.EncryptedClientSecret != "" {
		clientSecret, err = a.options.SecretBox.Decrypt(state.OIDC.EncryptedClientSecret)
		if err != nil {
			oidcRedirectError(w, r, realm, "unavailable")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	claims, err := a.oidcClient.ExchangeAndVerify(ctx, auth.OIDCProviderConfig{
		IssuerURL:     state.OIDC.IssuerURL,
		ClientID:      state.OIDC.ClientID,
		ClientSecret:  clientSecret,
		RedirectURL:   state.OIDC.RedirectURL,
		Scopes:        state.OIDC.Scopes,
		UsernameClaim: state.OIDC.UsernameClaim,
	}, code, tx.Verifier, tx.Nonce)
	if err != nil {
		oidcRedirectError(w, r, realm, "token_failed")
		return
	}
	if state.OIDC.UsernameClaim == "email" && !claims.EmailVerified {
		oidcRedirectError(w, r, realm, "email_unverified")
		return
	}
	identity := strings.TrimSpace(claims.ClaimString(state.OIDC.UsernameClaim))
	if identity == "" {
		oidcRedirectError(w, r, realm, "no_match")
		return
	}

	user, codeErr := matchOIDCUser(state.Users, identity, state.OIDC.AllowedSources)
	if codeErr != "" {
		oidcRedirectError(w, r, realm, codeErr)
		return
	}
	if realm == adminRealm && !user.Admin {
		oidcRedirectError(w, r, realm, "forbidden")
		return
	}

	mfaEnabled, mfaErr := a.isMFAEnabled(r.Context(), user.ID)
	if mfaErr != nil {
		oidcRedirectError(w, r, realm, "unavailable")
		return
	}
	if mfaEnabled {
		if err := a.issueMFAChallenge(r.Context(), w, r, realm, user.ID); err != nil {
			oidcRedirectError(w, r, realm, "unavailable")
			return
		}
		http.Redirect(w, r, oidcRedirectHome(realm)+"?mfa=1", http.StatusFound)
		return
	}

	token, err := identifier()
	if err != nil {
		oidcRedirectError(w, r, realm, "unavailable")
		return
	}
	csrf, err := identifier()
	if err != nil {
		oidcRedirectError(w, r, realm, "unavailable")
		return
	}
	issuedAt := time.Now()
	if err := a.saveSession(r.Context(), token, session{
		realm:        realm,
		userID:       user.ID,
		passwordHash: state.PasswordHashes[user.ID],
		csrf:         csrf,
		expires:      issuedAt.Add(8 * time.Hour),
	}, issuedAt); err != nil {
		oidcRedirectError(w, r, realm, "unavailable")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: realm.cookieName(), Value: token, Path: "/", MaxAge: 28800, HttpOnly: true, Secure: a.options.SecureCookie, SameSite: http.SameSiteStrictMode})
	_ = a.options.DB.Record(r.Context(), user.ID, "oidc.login")
	http.Redirect(w, r, oidcRedirectHome(realm), http.StatusFound)
}

// matchOIDCUser requires an exact single account match across allowed sources before
// checking enabled status, preventing a disabled directory account from silently failing
// over to a colliding local account (e.g. a local SuperAdmin with the same username).
func matchOIDCUser(users []domain.User, identity string, allowedSources []string) (domain.User, string) {
	var matches []domain.User
	for _, u := range users {
		if u.Deleted {
			continue
		}
		if len(allowedSources) > 0 {
			sourceTag := u.Source
			if sourceTag == "" {
				sourceTag = "local"
			}
			if !slices.Contains(allowedSources, sourceTag) {
				continue
			}
		}
		if strings.EqualFold(u.Username, identity) || (u.ExternalID != "" && u.ExternalID == identity) {
			matches = append(matches, u)
		}
	}
	if len(matches) == 0 {
		return domain.User{}, "no_match"
	}
	if len(matches) > 1 {
		return domain.User{}, "ambiguous"
	}
	if !matches[0].Enabled || matches[0].SourceDisabled {
		return domain.User{}, "no_match"
	}
	return matches[0], ""
}

func normalizeStringSlice(items []string) []string {
	out := make([]string, 0, len(items))
	for _, s := range items {
		s = strings.TrimSpace(s)
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
