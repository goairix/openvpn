package service

import (
	"context"
	"strings"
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

const (
	// MFAChallengeTTL bounds how long a pending 2FA login challenge remains valid.
	MFAChallengeTTL = 5 * time.Minute
	// MFAChallengeMaxAttempts caps failed TOTP/recovery attempts per challenge before destruction.
	MFAChallengeMaxAttempts = 5
	// MFAPendingSetupTTL bounds how long an unconfirmed TOTP setup secret remains valid.
	MFAPendingSetupTTL = 10 * time.Minute
	// MFAIssuerName is embedded in otpauth:// URIs for authenticator apps.
	MFAIssuerName = "GoAirix OpenVPN"
	// RecoveryCodeCount is the number of single-use recovery codes issued on activation or rotation.
	RecoveryCodeCount = 8
)

// MFAService orchestrates TOTP enrollment, login challenge verification, recovery codes, and security policy.
type MFAService struct {
	repo     authrepo.MFARepository
	settings authrepo.AuthSettingsRepository
	uow      sharedport.PolicyUnitOfWork
	totp     authport.TOTPProvider
	policy   *authservice.MFAPolicyService
	guard    *authservice.LoginGuard
	sessions *SessionService
	cipher   sharedport.SecretCipher
	ids      sharedport.IDGenerator
	clock    sharedport.Clock
}

// NewMFAService constructs an MFAService. repo may be nil when MFA storage is unavailable.
func NewMFAService(
	repo authrepo.MFARepository,
	settings authrepo.AuthSettingsRepository,
	uow sharedport.PolicyUnitOfWork,
	totp authport.TOTPProvider,
	policy *authservice.MFAPolicyService,
	guard *authservice.LoginGuard,
	sessions *SessionService,
	cipher sharedport.SecretCipher,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *MFAService {
	return &MFAService{
		repo:     repo,
		settings: settings,
		uow:      uow,
		totp:     totp,
		policy:   policy,
		guard:    guard,
		sessions: sessions,
		cipher:   cipher,
		ids:      ids,
		clock:    clock,
	}
}

// IsEnabled reports whether userID has active TOTP 2FA enrollment.
func (s *MFAService) IsEnabled(ctx context.Context, userID string) (bool, error) {
	if s.repo == nil || userID == "" {
		return false, nil
	}
	rec, found, err := s.repo.GetUserMFA(ctx, userID)
	if err != nil {
		return false, err
	}
	return found && rec.Enabled && rec.EncryptedSecret != "", nil
}

// SetupRequired reports whether an authenticated admin must complete 2FA setup under active security policy.
func (s *MFAService) SetupRequired(ctx context.Context, isAdmin bool, userID string) (bool, error) {
	snap, err := s.settings.ReadSettings(ctx)
	if err != nil {
		return false, err
	}
	if !isAdmin || !snap.SecurityPolicy.RequireAdminMFA {
		return false, nil
	}
	enabled, err := s.IsEnabled(ctx, userID)
	if err != nil {
		return false, err
	}
	return s.policy.SetupRequired(isAdmin, snap.SecurityPolicy.RequireAdminMFA, enabled), nil
}

// IssueChallenge creates and persists a short-lived single-use MFA login challenge, returning the raw token.
func (s *MFAService) IssueChallenge(
	ctx context.Context,
	realm authmodel.SessionRealm,
	userID string,
	clientIP string,
) (string, error) {
	if s.repo == nil {
		return "", autherr.ErrMFAUnavailable.WithMessage("MFA 存储未初始化")
	}
	token, err := s.ids.NewHex(16)
	if err != nil {
		return "", err
	}
	now := s.clock.Now().UTC()
	if err := s.repo.SaveChallenge(ctx, authmodel.MFAChallenge{
		TokenHash: HashToken(token),
		UserID:    userID,
		Realm:     realm,
		ClientIP:  clientIP,
		Attempts:  0,
		ExpiresAt: now.Add(MFAChallengeTTL),
		CreatedAt: now,
	}); err != nil {
		return "", err
	}
	return token, nil
}

// VerifyChallenge validates a TOTP or recovery code against an active login challenge with dual-key rate limiting
// and atomic step replay protection.
func (s *MFAService) VerifyChallenge(
	ctx context.Context,
	cmd command.VerifyMFAChallengeCommand,
) (response.VerifyMFAChallengeResult, error) {
	if s.repo == nil || s.cipher == nil || !s.cipher.Configured() {
		return response.VerifyMFAChallengeResult{}, autherr.ErrMFAUnavailable.WithMessage("服务端未配置主密钥或 MFA 存储不可用")
	}
	if strings.TrimSpace(cmd.ChallengeToken) == "" {
		return response.VerifyMFAChallengeResult{}, autherr.ErrMFAChallengeExpired
	}
	code := strings.TrimSpace(cmd.Code)
	if code == "" {
		return response.VerifyMFAChallengeResult{}, autherr.ErrInvalidCode.WithMessage("请输入 6 位动态验证码或恢复码")
	}

	tokenHash := HashToken(cmd.ChallengeToken)
	now := s.clock.Now().UTC()
	ch, found, err := s.repo.GetChallenge(ctx, tokenHash)
	if err != nil {
		return response.VerifyMFAChallengeResult{}, err
	}
	if !found || now.After(ch.ExpiresAt) || ch.Realm != cmd.Realm || (ch.ClientIP != "" && ch.ClientIP != cmd.ClientIP) {
		return response.VerifyMFAChallengeResult{ClearChallengeCookie: true}, autherr.ErrMFAChallengeExpired
	}

	// Rate-limit both per (IP, userID) and globally per userID to block IP-rotating brute force.
	limiterKey := "totp:" + ch.UserID
	globalKey := "totp-global:" + ch.UserID
	if !s.guard.Acquire(cmd.ClientIP, limiterKey, now) {
		return response.VerifyMFAChallengeResult{}, autherr.ErrRateLimited
	}
	if !s.guard.Acquire("*", globalKey, now) {
		s.guard.ReleaseNeutral(cmd.ClientIP, limiterKey)
		return response.VerifyMFAChallengeResult{}, autherr.ErrRateLimited.WithMessage("该账号验证码尝试过于频繁，请稍后重试")
	}
	outcome := "neutral"
	defer func() {
		t := s.clock.Now().UTC()
		switch outcome {
		case "failed":
			s.guard.Release(cmd.ClientIP, limiterKey, true, t)
			s.guard.Release("*", globalKey, true, t)
		case "succeeded":
			s.guard.Release(cmd.ClientIP, limiterKey, false, t)
			s.guard.Release("*", globalKey, false, t)
		default:
			s.guard.ReleaseNeutral(cmd.ClientIP, limiterKey)
			s.guard.ReleaseNeutral("*", globalKey)
		}
	}()

	user, ok, err := s.settings.FindUserByID(ctx, ch.UserID)
	if err != nil {
		return response.VerifyMFAChallengeResult{}, err
	}
	if !ok || !user.Enabled || user.SourceDisabled || user.Deleted {
		_, _, _ = s.repo.ConsumeChallenge(ctx, tokenHash)
		return response.VerifyMFAChallengeResult{ClearChallengeCookie: true}, autherr.ErrAccountDisabled
	}

	mfaRec, hasMFA, err := s.repo.GetUserMFA(ctx, user.ID)
	if err != nil {
		return response.VerifyMFAChallengeResult{}, err
	}
	if !hasMFA || !mfaRec.Enabled || mfaRec.EncryptedSecret == "" {
		_, _, _ = s.repo.ConsumeChallenge(ctx, tokenHash)
		return response.VerifyMFAChallengeResult{ClearChallengeCookie: true}, autherr.ErrMFAChallengeExpired.WithMessage("两步验证状态已变更，请重新登录")
	}

	secret, err := s.cipher.Decrypt(mfaRec.EncryptedSecret)
	if err != nil {
		return response.VerifyMFAChallengeResult{}, err
	}

	verified := false
	usedRecovery := false
	if step, matched := s.totp.VerifyCode(secret, code, now, mfaRec.LastUsedStep); matched {
		consumed, err := s.repo.VerifyAndConsumeTOTP(ctx, user.ID, step, now)
		if err != nil {
			return response.VerifyMFAChallengeResult{}, err
		}
		verified = consumed
	} else {
		consumed, err := s.repo.ConsumeRecoveryCode(ctx, user.ID, s.totp.HashRecoveryCode(code), now)
		if err != nil {
			return response.VerifyMFAChallengeResult{}, err
		}
		if consumed {
			verified = true
			usedRecovery = true
		}
	}

	if !verified {
		outcome = "failed"
		exceeded, _ := s.repo.IncrementChallengeAttempts(ctx, tokenHash, MFAChallengeMaxAttempts)
		if exceeded {
			return response.VerifyMFAChallengeResult{ClearChallengeCookie: true}, autherr.ErrMFAChallengeExpired.WithMessage("验证码连续错误次数过多，请重新登录")
		}
		return response.VerifyMFAChallengeResult{}, autherr.ErrMFAChallengeExpired.WithMessage("动态验证码或恢复码错误")
	}

	_, consumed, err := s.repo.ConsumeChallenge(ctx, tokenHash)
	if err != nil {
		return response.VerifyMFAChallengeResult{}, err
	}
	if !consumed {
		return response.VerifyMFAChallengeResult{ClearChallengeCookie: true}, autherr.ErrMFAChallengeExpired.WithMessage("两步验证会话已被使用，请重新登录")
	}
	outcome = "succeeded"

	if usedRecovery {
		_ = s.settings.RecordAudit(ctx, user.ID, "mfa.recovery.used")
	}
	return response.VerifyMFAChallengeResult{
		UserID:               user.ID,
		ClearChallengeCookie: true,
		UsedRecoveryCode:     usedRecovery,
	}, nil
}

// Status returns the user's 2FA enrollment state and policy requirement.
func (s *MFAService) Status(ctx context.Context, userID string, isAdmin bool) (response.MFAStatusResponse, error) {
	snap, err := s.settings.ReadSettings(ctx)
	if err != nil {
		return response.MFAStatusResponse{}, err
	}
	enabled := false
	remaining := 0
	if s.repo != nil {
		if rec, found, err := s.repo.GetUserMFA(ctx, userID); err == nil && found && rec.Enabled {
			enabled = true
			remaining = len(rec.RecoveryHashes)
		}
	}
	return response.MFAStatusResponse{
		Enabled:                enabled,
		RecoveryCodesRemaining: remaining,
		EncryptionConfigured:   s.cipher != nil && s.cipher.Configured(),
		RequiredByPolicy:       isAdmin && snap.SecurityPolicy.RequireAdminMFA,
	}, nil
}

// BeginSetup generates and stages an encrypted pending TOTP secret for userID.
func (s *MFAService) BeginSetup(ctx context.Context, userID, username string) (response.MFASetupResponse, error) {
	if s.cipher == nil || !s.cipher.Configured() {
		return response.MFASetupResponse{}, autherr.ErrEncryptionRequired.WithMessage("启用 2FA 前必须先配置静态加密主密钥（-encryption-key-file / secrets/encryption-key）")
	}
	if s.repo == nil {
		return response.MFASetupResponse{}, autherr.ErrMFAUnavailable.WithMessage("MFA 存储不可用")
	}
	enabled, err := s.IsEnabled(ctx, userID)
	if err != nil {
		return response.MFASetupResponse{}, err
	}
	if enabled {
		return response.MFASetupResponse{}, autherr.ErrMFAAlreadyEnabled
	}
	secret, err := s.totp.GenerateSecret()
	if err != nil {
		return response.MFASetupResponse{}, err
	}
	encrypted, err := s.cipher.Encrypt(secret)
	if err != nil {
		return response.MFASetupResponse{}, err
	}
	now := s.clock.Now().UTC()
	if err := s.repo.SetPendingMFA(ctx, userID, encrypted, now.Add(MFAPendingSetupTTL), now); err != nil {
		return response.MFASetupResponse{}, err
	}
	return response.MFASetupResponse{
		Secret:     secret,
		OTPAuthURI: s.totp.BuildOTPAuthURI(MFAIssuerName, username, secret),
	}, nil
}

// ConfirmSetup verifies the first TOTP code, activates 2FA, and returns one-time recovery codes.
func (s *MFAService) ConfirmSetup(ctx context.Context, userID, code string) (response.MFARecoveryCodesResponse, error) {
	if s.cipher == nil || !s.cipher.Configured() {
		return response.MFARecoveryCodesResponse{}, autherr.ErrEncryptionRequired
	}
	if s.repo == nil {
		return response.MFARecoveryCodesResponse{}, autherr.ErrMFAUnavailable.WithMessage("MFA 存储不可用")
	}
	rec, found, err := s.repo.GetUserMFA(ctx, userID)
	if err != nil {
		return response.MFARecoveryCodesResponse{}, err
	}
	now := s.clock.Now().UTC()
	if found && rec.Enabled {
		return response.MFARecoveryCodesResponse{}, autherr.ErrMFAAlreadyEnabled.WithMessage("当前账号已启用 2FA")
	}
	if !found || rec.PendingSecret == "" || now.After(rec.PendingExpiresAt) {
		return response.MFARecoveryCodesResponse{}, autherr.ErrMFAPendingExpired
	}
	secret, err := s.cipher.Decrypt(rec.PendingSecret)
	if err != nil {
		return response.MFARecoveryCodesResponse{}, err
	}
	step, ok := s.totp.VerifyCode(secret, code, now, 0)
	if !ok {
		return response.MFARecoveryCodesResponse{}, autherr.ErrInvalidCode.WithMessage("动态验证码不正确，请核对验证器时间并重试")
	}
	plainCodes, hashes, err := s.totp.GenerateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return response.MFARecoveryCodesResponse{}, err
	}
	if err := s.repo.ActivateMFA(ctx, userID, rec.PendingSecret, hashes, step, now); err != nil {
		return response.MFARecoveryCodesResponse{}, err
	}
	_ = s.settings.RecordAudit(ctx, userID, "mfa.enable")
	return response.MFARecoveryCodesResponse{RecoveryCodes: plainCodes}, nil
}

// Disable removes a user's own 2FA enrollment after enforcing policy and verifying a TOTP or recovery code.
func (s *MFAService) Disable(ctx context.Context, cmd command.DisableMFACommand) error {
	if s.cipher == nil || !s.cipher.Configured() || s.repo == nil {
		return autherr.ErrMFAUnavailable
	}
	snap, err := s.settings.ReadSettings(ctx)
	if err != nil {
		return err
	}
	if err := s.policy.CanDisable(cmd.IsAdmin, snap.SecurityPolicy.RequireAdminMFA); err != nil {
		return err
	}
	rec, found, err := s.repo.GetUserMFA(ctx, cmd.UserID)
	if err != nil {
		return err
	}
	if !found || !rec.Enabled {
		return autherr.ErrMFANotEnabled
	}
	now := s.clock.Now().UTC()
	limiterKey := "mfa-manage:" + cmd.UserID
	if !s.guard.Acquire(cmd.ClientIP, limiterKey, now) {
		return autherr.ErrRateLimited.WithMessage("验证码验证尝试过于频繁，请稍后重试")
	}
	outcome := "neutral"
	defer func() {
		t := s.clock.Now().UTC()
		switch outcome {
		case "failed":
			s.guard.Release(cmd.ClientIP, limiterKey, true, t)
		case "succeeded":
			s.guard.Release(cmd.ClientIP, limiterKey, false, t)
		default:
			s.guard.ReleaseNeutral(cmd.ClientIP, limiterKey)
		}
	}()
	secret, err := s.cipher.Decrypt(rec.EncryptedSecret)
	if err != nil {
		return err
	}
	valid := false
	if step, ok := s.totp.VerifyCode(secret, cmd.Code, now, rec.LastUsedStep); ok {
		valid, err = s.repo.VerifyAndConsumeTOTP(ctx, cmd.UserID, step, now)
		if err != nil {
			return err
		}
	} else {
		valid, err = s.repo.ConsumeRecoveryCode(ctx, cmd.UserID, s.totp.HashRecoveryCode(cmd.Code), now)
		if err != nil {
			return err
		}
	}
	if !valid {
		outcome = "failed"
		return autherr.ErrInvalidCode
	}
	outcome = "succeeded"
	if err := s.repo.DeleteUserMFA(ctx, cmd.UserID); err != nil {
		return err
	}
	_ = s.settings.RecordAudit(ctx, cmd.UserID, "mfa.disable")
	return nil
}

// RotateRecoveryCodes verifies a fresh TOTP code and replaces the user's recovery code set.
func (s *MFAService) RotateRecoveryCodes(
	ctx context.Context,
	cmd command.RotateRecoveryCodesCommand,
) (response.MFARecoveryCodesResponse, error) {
	if s.cipher == nil || !s.cipher.Configured() || s.repo == nil {
		return response.MFARecoveryCodesResponse{}, autherr.ErrMFAUnavailable
	}
	rec, found, err := s.repo.GetUserMFA(ctx, cmd.UserID)
	if err != nil {
		return response.MFARecoveryCodesResponse{}, err
	}
	if !found || !rec.Enabled {
		return response.MFARecoveryCodesResponse{}, autherr.ErrMFANotEnabled
	}
	now := s.clock.Now().UTC()
	limiterKey := "mfa-manage:" + cmd.UserID
	if !s.guard.Acquire(cmd.ClientIP, limiterKey, now) {
		return response.MFARecoveryCodesResponse{}, autherr.ErrRateLimited.WithMessage("验证码验证尝试过于频繁，请稍后重试")
	}
	outcome := "neutral"
	defer func() {
		t := s.clock.Now().UTC()
		switch outcome {
		case "failed":
			s.guard.Release(cmd.ClientIP, limiterKey, true, t)
		case "succeeded":
			s.guard.Release(cmd.ClientIP, limiterKey, false, t)
		default:
			s.guard.ReleaseNeutral(cmd.ClientIP, limiterKey)
		}
	}()
	secret, err := s.cipher.Decrypt(rec.EncryptedSecret)
	if err != nil {
		return response.MFARecoveryCodesResponse{}, err
	}
	step, ok := s.totp.VerifyCode(secret, cmd.Code, now, rec.LastUsedStep)
	if !ok {
		outcome = "failed"
		return response.MFARecoveryCodesResponse{}, autherr.ErrInvalidCode.WithMessage("动态验证码错误")
	}
	consumed, err := s.repo.VerifyAndConsumeTOTP(ctx, cmd.UserID, step, now)
	if err != nil {
		return response.MFARecoveryCodesResponse{}, err
	}
	if !consumed {
		outcome = "failed"
		return response.MFARecoveryCodesResponse{}, autherr.ErrCodeReused
	}
	outcome = "succeeded"
	plainCodes, hashes, err := s.totp.GenerateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return response.MFARecoveryCodesResponse{}, err
	}
	if err := s.repo.UpdateRecoveryHashes(ctx, cmd.UserID, hashes, now); err != nil {
		return response.MFARecoveryCodesResponse{}, err
	}
	_ = s.settings.RecordAudit(ctx, cmd.UserID, "mfa.recovery.rotate")
	return response.MFARecoveryCodesResponse{RecoveryCodes: plainCodes}, nil
}

// ResetUserMFA clears targetUserID's 2FA enrollment and revokes their active web sessions.
func (s *MFAService) ResetUserMFA(ctx context.Context, actorID, targetUserID string) error {
	if s.repo == nil {
		return autherr.ErrMFAUnavailable.WithMessage("MFA 存储不可用")
	}
	target, found, err := s.settings.FindUserByID(ctx, targetUserID)
	if err != nil {
		return err
	}
	if !found || target.Deleted {
		return autherr.ErrAccountNotFound
	}
	if err := s.repo.DeleteUserMFA(ctx, targetUserID); err != nil {
		return err
	}
	if s.sessions != nil {
		_ = s.sessions.DeleteUserSessions(ctx, targetUserID)
	}
	_ = s.settings.RecordAudit(ctx, actorID, "mfa.reset "+targetUserID)
	return nil
}

// DeleteUserMFA removes all MFA challenges and enrollment records for a deleted user.
func (s *MFAService) DeleteUserMFA(ctx context.Context, userID string) error {
	if s.repo == nil || userID == "" {
		return nil
	}
	if err := s.repo.DeleteUserChallenges(ctx, userID); err != nil {
		return err
	}
	return s.repo.DeleteUserMFA(ctx, userID)
}

// DeleteUserChallenges invalidates pending login MFA challenges for userID.
func (s *MFAService) DeleteUserChallenges(ctx context.Context, userID string) {
	if s.repo != nil && userID != "" {
		_ = s.repo.DeleteUserChallenges(ctx, userID)
	}
}

// PurgeExpiredChallenges deletes expired MFA login challenges.
func (s *MFAService) PurgeExpiredChallenges(ctx context.Context) {
	if s.repo != nil {
		_ = s.repo.PurgeExpiredChallenges(ctx, s.clock.Now().UTC())
	}
}

// ReadSecurityPolicy returns platform authentication security settings and caller MFA readiness.
func (s *MFAService) ReadSecurityPolicy(ctx context.Context, actorID string) (response.SecurityPolicyResponse, error) {
	snap, err := s.settings.ReadSettings(ctx)
	if err != nil {
		return response.SecurityPolicyResponse{}, err
	}
	selfMFA, err := s.IsEnabled(ctx, actorID)
	if err != nil {
		return response.SecurityPolicyResponse{}, err
	}
	return response.SecurityPolicyResponse{
		Policy:                snap.SecurityPolicy,
		MaxDevicesPerProtocol: authmodel.EffectiveMaxDevicesPerProtocol(snap.MaxDevicesPerProtocol),
		EncryptionConfigured:  s.cipher != nil && s.cipher.Configured(),
		SelfMFAEnabled:        selfMFA,
	}, nil
}

// SaveSecurityPolicy validates and atomically updates platform authentication security settings.
func (s *MFAService) SaveSecurityPolicy(
	ctx context.Context,
	actorID string,
	cmd command.SaveSecurityPolicyCommand,
) (response.SecurityPolicyResponse, error) {
	if cmd.MaxDevicesPerProtocol != nil {
		if *cmd.MaxDevicesPerProtocol < 1 || *cmd.MaxDevicesPerProtocol > authmodel.MaxAllowedDevicesPerProtocol {
			return response.SecurityPolicyResponse{}, autherr.ErrInvalidMaxDevices
		}
	}
	if cmd.DataPlaneReAuthHours != nil {
		if *cmd.DataPlaneReAuthHours < 0 || *cmd.DataPlaneReAuthHours > authmodel.MaxDataPlaneReAuthHours {
			return response.SecurityPolicyResponse{}, autherr.ErrInvalidStepUpPolicy.WithMessage("全局数据面重认证周期须在 0–168 小时之间")
		}
	}
	if cmd.StepUpTTLHours != nil {
		if *cmd.StepUpTTLHours < 0 || *cmd.StepUpTTLHours > authmodel.MaxStepUpTTLHours {
			return response.SecurityPolicyResponse{}, autherr.ErrInvalidStepUpPolicy.WithMessage("单次重认证有效时长须在 0–72 小时之间")
		}
	}
	if cmd.RequireAdminMFA != nil && *cmd.RequireAdminMFA {
		if s.cipher == nil || !s.cipher.Configured() {
			return response.SecurityPolicyResponse{}, autherr.ErrEncryptionRequired.WithMessage("开启强制管理员 2FA 前必须先配置静态加密主密钥（-encryption-key-file）")
		}
		selfMFA, err := s.IsEnabled(ctx, actorID)
		if err != nil {
			return response.SecurityPolicyResponse{}, err
		}
		if !selfMFA {
			return response.SecurityPolicyResponse{}, autherr.ErrSelfMFARequired
		}
	}
	if err := s.uow.WithinPolicyTx(ctx, actorID, "security.policy", func(txCtx context.Context) error {
		return s.settings.SaveSecurityPolicy(txCtx, authrepo.SecurityPolicyPatch{
			RequireAdminMFA:       cmd.RequireAdminMFA,
			MaxDevicesPerProtocol: cmd.MaxDevicesPerProtocol,
			DataPlaneReAuthHours:  cmd.DataPlaneReAuthHours,
			StepUpTTLHours:        cmd.StepUpTTLHours,
			StepUpRequireMFA:      cmd.StepUpRequireMFA,
		})
	}); err != nil {
		return response.SecurityPolicyResponse{}, err
	}
	return s.ReadSecurityPolicy(ctx, actorID)
}
