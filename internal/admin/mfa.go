package admin

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/auth"
	"github.com/goairix/openvpn/internal/domain"
)

const (
	mfaChallengeCookie   = "openvpn_mfa_challenge"
	mfaChallengeTTL      = 5 * time.Minute
	mfaChallengeMaxTries = 5
	mfaPendingSetupTTL   = 10 * time.Minute
	mfaIssuerName        = "GoAirix OpenVPN"
)

func resolveMFAStore(options Options) domain.MFAStore {
	if options.MFAStore != nil {
		return options.MFAStore
	}
	if provider, ok := options.DB.(interface{ MFAStore() domain.MFAStore }); ok {
		return provider.MFAStore()
	}
	if direct, ok := options.DB.(domain.MFAStore); ok {
		return direct
	}
	return nil
}

func (a *app) isMFAEnabled(ctx context.Context, userID string) (bool, error) {
	if a.mfaStore == nil || userID == "" {
		return false, nil
	}
	rec, found, err := a.mfaStore.GetUserMFA(ctx, userID)
	if err != nil {
		return false, err
	}
	return found && rec.Enabled && rec.EncryptedSecret != "", nil
}

func (a *app) mfaSetupRequired(ctx context.Context, state domain.State, user domain.User) (bool, error) {
	if !user.Admin || !state.SecurityPolicy.RequireAdminMFA {
		return false, nil
	}
	enabled, err := a.isMFAEnabled(ctx, user.ID)
	if err != nil {
		return false, err
	}
	return !enabled, nil
}

func (a *app) deleteUserMFA(ctx context.Context, userID string) error {
	if a.mfaStore == nil || userID == "" {
		return nil
	}
	if err := a.mfaStore.DeleteUserMFAChallenges(ctx, userID); err != nil {
		return err
	}
	return a.mfaStore.DeleteUserMFA(ctx, userID)
}

func (a *app) deleteUserMFAChallenges(ctx context.Context, userID string) {
	if a.mfaStore != nil && userID != "" {
		_ = a.mfaStore.DeleteUserMFAChallenges(ctx, userID)
	}
}

func (a *app) purgeExpiredMFAChallenges(ctx context.Context) {
	if a.mfaStore != nil {
		_ = a.mfaStore.PurgeExpiredMFAChallenges(ctx, time.Now().UTC())
	}
}

func mfaSetupExempt(pattern string) bool {
	switch pattern {
	case "GET /api/session", "DELETE /api/session", "PUT /api/me/password",
		"GET /api/me/mfa", "POST /api/me/mfa/setup", "POST /api/me/mfa/confirm":
		return true
	default:
		return false
	}
}

func (a *app) issueMFAChallenge(ctx context.Context, w http.ResponseWriter, r *http.Request, realm sessionRealm, userID string) error {
	if a.mfaStore == nil {
		return errors.New("MFA 存储未初始化")
	}
	token, err := identifier()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := a.mfaStore.SaveMFAChallenge(ctx, domain.MFAChallenge{
		TokenHash: sessionTokenHash(token),
		UserID:    userID,
		Realm:     string(realm),
		ClientIP:  clientIP(r, a.options.TrustedProxies),
		Attempts:  0,
		ExpiresAt: now.Add(mfaChallengeTTL),
		CreatedAt: now,
	}); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     mfaChallengeCookie,
		Value:    token,
		Path:     "/",
		MaxAge:   int(mfaChallengeTTL.Seconds()),
		HttpOnly: true,
		Secure:   a.options.SecureCookie,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (a *app) clearMFAChallengeCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     mfaChallengeCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   a.options.SecureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

func (a *app) verifyTOTP(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" && origin != "https://"+r.Host && origin != "http://"+r.Host {
		fail(w, 403, errors.New("请求来源不匹配"))
		return
	}
	if a.mfaStore == nil || a.options.SecretBox == nil {
		fail(w, http.StatusConflict, errors.New("服务端未配置主密钥或 MFA 存储不可用"))
		return
	}
	cookie, err := r.Cookie(mfaChallengeCookie)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		fail(w, 401, errors.New("两步验证会话已过期，请重新登录"))
		return
	}
	var input struct{ Code string }
	if !decode(w, r, &input) {
		return
	}
	code := strings.TrimSpace(input.Code)
	if code == "" {
		fail(w, 400, errors.New("请输入 6 位动态验证码或恢复码"))
		return
	}

	tokenHash := sessionTokenHash(cookie.Value)
	now := time.Now().UTC()
	ip := clientIP(r, a.options.TrustedProxies)

	ch, found, err := a.mfaStore.GetMFAChallenge(r.Context(), tokenHash)
	if err != nil {
		fail(w, 500, err)
		return
	}
	realm := requestRealm(r)
	if !found || now.After(ch.ExpiresAt) || sessionRealm(ch.Realm) != realm || (ch.ClientIP != "" && ch.ClientIP != ip) {
		a.clearMFAChallengeCookie(w)
		fail(w, 401, errors.New("两步验证会话已过期，请重新登录"))
		return
	}

	// Rate-limit both per (IP, userID) and globally per userID (IP-independent) so rotating IPs
	// after obtaining a user's password cannot bypass TOTP brute-force lockout.
	limiterKey := "totp:" + ch.UserID
	globalKey := "totp-global:" + ch.UserID
	if !a.limiter.Acquire(ip, limiterKey, now) {
		fail(w, http.StatusTooManyRequests, errors.New("验证尝试过于频繁，请稍后重试"))
		return
	}
	if !a.limiter.Acquire("*", globalKey, now) {
		a.limiter.ReleaseNeutral(ip, limiterKey)
		fail(w, http.StatusTooManyRequests, errors.New("该账号验证码尝试过于频繁，请稍后重试"))
		return
	}
	outcome := "neutral"
	defer func() {
		switch outcome {
		case "failed":
			t := time.Now()
			a.limiter.Release(ip, limiterKey, true, t)
			a.limiter.Release("*", globalKey, true, t)
		case "succeeded":
			t := time.Now()
			a.limiter.Release(ip, limiterKey, false, t)
			a.limiter.Release("*", globalKey, false, t)
		default:
			a.limiter.ReleaseNeutral(ip, limiterKey)
			a.limiter.ReleaseNeutral("*", globalKey)
		}
	}()

	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	idx := slices.IndexFunc(state.Users, func(u domain.User) bool {
		return u.ID == ch.UserID && u.Enabled && !u.SourceDisabled && !u.Deleted
	})
	if idx < 0 {
		_, _, _ = a.mfaStore.ConsumeMFAChallenge(r.Context(), tokenHash)
		a.clearMFAChallengeCookie(w)
		fail(w, 401, errors.New("账号已停用"))
		return
	}
	user := state.Users[idx]

	mfaRec, hasMFA, err := a.mfaStore.GetUserMFA(r.Context(), user.ID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	if !hasMFA || !mfaRec.Enabled || mfaRec.EncryptedSecret == "" {
		_, _, _ = a.mfaStore.ConsumeMFAChallenge(r.Context(), tokenHash)
		a.clearMFAChallengeCookie(w)
		fail(w, 401, errors.New("两步验证状态已变更，请重新登录"))
		return
	}
	secret, err := a.options.SecretBox.Decrypt(mfaRec.EncryptedSecret)
	if err != nil {
		fail(w, 500, errors.New("无法解密 2FA 密钥"))
		return
	}

	verified := false
	usedRecovery := false
	if step, ok := auth.VerifyTOTPCode(secret, code, now, mfaRec.LastUsedStep); ok {
		consumed, err := a.mfaStore.VerifyAndConsumeTOTP(r.Context(), user.ID, step, now)
		if err != nil {
			fail(w, 500, err)
			return
		}
		verified = consumed
	} else {
		consumed, err := a.mfaStore.ConsumeRecoveryCode(r.Context(), user.ID, auth.HashRecoveryCode(code), now)
		if err != nil {
			fail(w, 500, err)
			return
		}
		if consumed {
			verified = true
			usedRecovery = true
		}
	}

	if !verified {
		outcome = "failed"
		exceeded, _ := a.mfaStore.IncrementMFAChallengeAttempts(r.Context(), tokenHash, mfaChallengeMaxTries)
		if exceeded {
			a.clearMFAChallengeCookie(w)
			fail(w, 401, errors.New("验证码连续错误次数过多，请重新登录"))
			return
		}
		fail(w, 401, errors.New("动态验证码或恢复码错误"))
		return
	}

	if _, consumed, err := a.mfaStore.ConsumeMFAChallenge(r.Context(), tokenHash); err != nil {
		fail(w, 500, err)
		return
	} else if !consumed {
		fail(w, 401, errors.New("两步验证会话已被使用，请重新登录"))
		return
	}
	outcome = "succeeded"
	a.clearMFAChallengeCookie(w)

	if usedRecovery {
		_ = a.options.DB.Record(r.Context(), user.ID, "mfa.recovery.used")
	}

	a.issueSessionResponse(w, r, realm, state, user, true)
}

func (a *app) issueSessionResponse(w http.ResponseWriter, r *http.Request, realm sessionRealm, state domain.State, user domain.User, mfaEnabled bool) {
	token, err := identifier()
	if err != nil {
		fail(w, 500, err)
		return
	}
	csrf, err := identifier()
	if err != nil {
		fail(w, 500, err)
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
		fail(w, 500, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: realm.cookieName(), Value: token, Path: "/", MaxAge: 28800, HttpOnly: true, Secure: a.options.SecureCookie, SameSite: http.SameSiteStrictMode})
	w.Header().Set("Cache-Control", "no-store")
	setupRequired := user.Admin && state.SecurityPolicy.RequireAdminMFA && !mfaEnabled
	write(w, 200, map[string]any{
		"CSRF":               csrf,
		"User":               user,
		"MustChangePassword": user.MustChangePassword,
		"MFAEnabled":         mfaEnabled,
		"MFASetupRequired":   setupRequired,
	})
}

func (a *app) readMyMFA(w http.ResponseWriter, r *http.Request) {
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	user := principal(r)
	enabled := false
	remaining := 0
	if a.mfaStore != nil {
		if rec, found, err := a.mfaStore.GetUserMFA(r.Context(), user.ID); err == nil && found && rec.Enabled {
			enabled = true
			remaining = len(rec.RecoveryHashes)
		}
	}
	write(w, 200, map[string]any{
		"Enabled":                enabled,
		"RecoveryCodesRemaining": remaining,
		"EncryptionConfigured":   a.options.SecretBox != nil,
		"RequiredByPolicy":       user.Admin && state.SecurityPolicy.RequireAdminMFA,
	})
}

func (a *app) setupMyMFA(w http.ResponseWriter, r *http.Request) {
	if a.options.SecretBox == nil {
		fail(w, http.StatusConflict, errors.New("启用 2FA 前必须先配置静态加密主密钥（-encryption-key-file / secrets/encryption-key）"))
		return
	}
	if a.mfaStore == nil {
		fail(w, 500, errors.New("MFA 存储不可用"))
		return
	}
	user := principal(r)
	enabled, err := a.isMFAEnabled(r.Context(), user.ID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	if enabled {
		fail(w, http.StatusConflict, errors.New("当前账号已启用 2FA，如需更换请先关闭后再重新绑定"))
		return
	}
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		fail(w, 500, err)
		return
	}
	encrypted, err := a.options.SecretBox.Encrypt(secret)
	if err != nil {
		fail(w, 500, err)
		return
	}
	now := time.Now().UTC()
	if err := a.mfaStore.SetPendingMFA(r.Context(), user.ID, encrypted, now.Add(mfaPendingSetupTTL), now); err != nil {
		fail(w, 500, err)
		return
	}
	write(w, 200, map[string]any{
		"Secret":     secret,
		"OTPAuthURI": auth.BuildOTPAuthURI(mfaIssuerName, user.Username, secret),
	})
}

func (a *app) confirmMyMFA(w http.ResponseWriter, r *http.Request) {
	if a.options.SecretBox == nil {
		fail(w, http.StatusConflict, errors.New("未配置静态加密主密钥"))
		return
	}
	if a.mfaStore == nil {
		fail(w, 500, errors.New("MFA 存储不可用"))
		return
	}
	var input struct{ Code string }
	if !decode(w, r, &input) {
		return
	}
	user := principal(r)
	rec, found, err := a.mfaStore.GetUserMFA(r.Context(), user.ID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	now := time.Now().UTC()
	if found && rec.Enabled {
		fail(w, http.StatusConflict, errors.New("当前账号已启用 2FA"))
		return
	}
	if !found || rec.PendingSecret == "" || now.After(rec.PendingExpiresAt) {
		fail(w, 400, errors.New("2FA 绑定已过期，请重新生成二维码"))
		return
	}
	secret, err := a.options.SecretBox.Decrypt(rec.PendingSecret)
	if err != nil {
		fail(w, 500, errors.New("无法解密待确认的 2FA 密钥"))
		return
	}
	step, ok := auth.VerifyTOTPCode(secret, input.Code, now, 0)
	if !ok {
		fail(w, 400, errors.New("动态验证码不正确，请核对验证器时间并重试"))
		return
	}
	plainCodes, hashes, err := auth.GenerateRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		fail(w, 500, err)
		return
	}
	if err := a.mfaStore.ActivateMFA(r.Context(), user.ID, rec.PendingSecret, hashes, step, now); err != nil {
		fail(w, 500, err)
		return
	}
	_ = a.options.DB.Record(r.Context(), user.ID, "mfa.enable")
	write(w, 200, map[string]any{"RecoveryCodes": plainCodes})
}

func (a *app) disableMyMFA(w http.ResponseWriter, r *http.Request) {
	if a.options.SecretBox == nil || a.mfaStore == nil {
		fail(w, http.StatusConflict, errors.New("MFA 服务不可用"))
		return
	}
	var input struct{ Code string }
	if !decode(w, r, &input) {
		return
	}
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	user := principal(r)
	if user.Admin && state.SecurityPolicy.RequireAdminMFA {
		fail(w, 403, errors.New("系统已开启「强制管理员启用 2FA」策略，无法自行关闭"))
		return
	}
	rec, found, err := a.mfaStore.GetUserMFA(r.Context(), user.ID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	if !found || !rec.Enabled {
		fail(w, 400, errors.New("当前账号尚未启用 2FA"))
		return
	}
	now := time.Now().UTC()
	ip := clientIP(r, a.options.TrustedProxies)
	limiterKey := "mfa-manage:" + user.ID
	if !a.limiter.Acquire(ip, limiterKey, now) {
		fail(w, http.StatusTooManyRequests, errors.New("验证码验证尝试过于频繁，请稍后重试"))
		return
	}
	outcome := "neutral"
	defer func() {
		switch outcome {
		case "failed":
			a.limiter.Release(ip, limiterKey, true, time.Now())
		case "succeeded":
			a.limiter.Release(ip, limiterKey, false, time.Now())
		default:
			a.limiter.ReleaseNeutral(ip, limiterKey)
		}
	}()
	secret, err := a.options.SecretBox.Decrypt(rec.EncryptedSecret)
	if err != nil {
		fail(w, 500, errors.New("无法解密 2FA 密钥"))
		return
	}
	valid := false
	if step, ok := auth.VerifyTOTPCode(secret, input.Code, now, rec.LastUsedStep); ok {
		valid, err = a.mfaStore.VerifyAndConsumeTOTP(r.Context(), user.ID, step, now)
		if err != nil {
			fail(w, 500, err)
			return
		}
	} else {
		valid, err = a.mfaStore.ConsumeRecoveryCode(r.Context(), user.ID, auth.HashRecoveryCode(input.Code), now)
		if err != nil {
			fail(w, 500, err)
			return
		}
	}
	if !valid {
		outcome = "failed"
		fail(w, 400, errors.New("动态验证码或恢复码错误"))
		return
	}
	outcome = "succeeded"
	if err := a.mfaStore.DeleteUserMFA(r.Context(), user.ID); err != nil {
		fail(w, 500, err)
		return
	}
	_ = a.options.DB.Record(r.Context(), user.ID, "mfa.disable")
	write(w, 200, struct{}{})
}

func (a *app) rotateMyRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	if a.options.SecretBox == nil || a.mfaStore == nil {
		fail(w, http.StatusConflict, errors.New("MFA 服务不可用"))
		return
	}
	var input struct{ Code string }
	if !decode(w, r, &input) {
		return
	}
	user := principal(r)
	rec, found, err := a.mfaStore.GetUserMFA(r.Context(), user.ID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	if !found || !rec.Enabled {
		fail(w, 400, errors.New("当前账号尚未启用 2FA"))
		return
	}
	now := time.Now().UTC()
	ip := clientIP(r, a.options.TrustedProxies)
	limiterKey := "mfa-manage:" + user.ID
	if !a.limiter.Acquire(ip, limiterKey, now) {
		fail(w, http.StatusTooManyRequests, errors.New("验证码验证尝试过于频繁，请稍后重试"))
		return
	}
	outcome := "neutral"
	defer func() {
		switch outcome {
		case "failed":
			a.limiter.Release(ip, limiterKey, true, time.Now())
		case "succeeded":
			a.limiter.Release(ip, limiterKey, false, time.Now())
		default:
			a.limiter.ReleaseNeutral(ip, limiterKey)
		}
	}()
	secret, err := a.options.SecretBox.Decrypt(rec.EncryptedSecret)
	if err != nil {
		fail(w, 500, errors.New("无法解密 2FA 密钥"))
		return
	}
	step, ok := auth.VerifyTOTPCode(secret, input.Code, now, rec.LastUsedStep)
	if !ok {
		outcome = "failed"
		fail(w, 400, errors.New("动态验证码错误"))
		return
	}
	consumed, err := a.mfaStore.VerifyAndConsumeTOTP(r.Context(), user.ID, step, now)
	if err != nil {
		fail(w, 500, err)
		return
	}
	if !consumed {
		outcome = "failed"
		fail(w, 400, errors.New("动态验证码已使用，请等待下一周期"))
		return
	}
	outcome = "succeeded"
	plainCodes, hashes, err := auth.GenerateRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		fail(w, 500, err)
		return
	}
	if err := a.mfaStore.UpdateRecoveryHashes(r.Context(), user.ID, hashes, now); err != nil {
		fail(w, 500, err)
		return
	}
	_ = a.options.DB.Record(r.Context(), user.ID, "mfa.recovery.rotate")
	write(w, 200, map[string]any{"RecoveryCodes": plainCodes})
}

func (a *app) resetUserMFA(w http.ResponseWriter, r *http.Request) {
	if a.mfaStore == nil {
		fail(w, 500, errors.New("MFA 存储不可用"))
		return
	}
	targetID := r.PathValue("id")
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	if !slices.ContainsFunc(state.Users, func(u domain.User) bool { return u.ID == targetID && !u.Deleted }) {
		fail(w, 404, errors.New("账号不存在"))
		return
	}
	if err := a.mfaStore.DeleteUserMFA(r.Context(), targetID); err != nil {
		fail(w, 500, err)
		return
	}
	a.deleteUserSessions(r.Context(), targetID)
	_ = a.options.DB.Record(r.Context(), principal(r).ID, "mfa.reset "+targetID)
	write(w, 200, struct{}{})
}

func (a *app) readSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	selfMFA, err := a.isMFAEnabled(r.Context(), principal(r).ID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	write(w, 200, map[string]any{
		"Policy":                state.SecurityPolicy,
		"MaxDevicesPerProtocol": state.EffectiveMaxDevicesPerProtocol(),
		"EncryptionConfigured":  a.options.SecretBox != nil,
		"SelfMFAEnabled":        selfMFA,
	})
}

func (a *app) saveSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	var input struct {
		RequireAdminMFA       *bool
		MaxDevicesPerProtocol *int
	}
	if !decode(w, r, &input) {
		return
	}
	if input.MaxDevicesPerProtocol != nil {
		if *input.MaxDevicesPerProtocol < 1 || *input.MaxDevicesPerProtocol > domain.MaxAllowedDevicesPerProtocol {
			fail(w, 400, errors.New("每协议最大设备数须在 1–10 之间"))
			return
		}
	}
	if input.RequireAdminMFA != nil && *input.RequireAdminMFA {
		if a.options.SecretBox == nil {
			fail(w, http.StatusConflict, errors.New("开启强制管理员 2FA 前必须先配置静态加密主密钥（-encryption-key-file）"))
			return
		}
		selfMFA, err := a.isMFAEnabled(r.Context(), principal(r).ID)
		if err != nil {
			fail(w, 500, err)
			return
		}
		if !selfMFA {
			fail(w, 400, errors.New("请先为当前超级管理员绑定 2FA，再开启强制策略"))
			return
		}
	}
	if err := a.options.DB.Update(r.Context(), principal(r).ID, "security.policy", func(s *domain.State) error {
		if input.RequireAdminMFA != nil {
			s.SecurityPolicy.RequireAdminMFA = *input.RequireAdminMFA
		}
		if input.MaxDevicesPerProtocol != nil {
			s.MaxDevicesPerProtocol = *input.MaxDevicesPerProtocol
		}
		return nil
	}); err != nil {
		fail(w, 500, err)
		return
	}
	a.readSecurityPolicy(w, r)
}
