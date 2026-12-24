package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	autherr "github.com/goairix/openvpn/internal/domain/auth/errors"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authport "github.com/goairix/openvpn/internal/domain/auth/port"
	authrepo "github.com/goairix/openvpn/internal/domain/auth/repository"
	authservice "github.com/goairix/openvpn/internal/domain/auth/service"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idport "github.com/goairix/openvpn/internal/domain/identity/port"
	idrepo "github.com/goairix/openvpn/internal/domain/identity/repository"
	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// StepUpResourceCounter counts how many currently authorized resources for userID require Step-Up.
type StepUpResourceCounter func(ctx context.Context, userID string, globalRequired bool) (int, error)

// DynamicPolicySyncer triggers an immediate digest-gated dynamic policy sync when Step-Up state changes.
type DynamicPolicySyncer func(ctx context.Context, actor, reason string) error

// StepUpService manages VPN data-plane Step-Up re-authentication passes.
type StepUpService struct {
	repo       authrepo.StepUpRepository
	mfa        authrepo.MFARepository
	settings   authrepo.AuthSettingsRepository
	users      idrepo.UserRepository
	totp       authport.TOTPProvider
	hasher     idport.PasswordHasher
	guard      *authservice.LoginGuard
	accessCtrl *idsvc.AccessControlService
	cipher     sharedport.SecretCipher
	ids        sharedport.IDGenerator
	clock      sharedport.Clock
	countRes   StepUpResourceCounter
	syncPolicy DynamicPolicySyncer
}

// NewStepUpService constructs a StepUpService.
func NewStepUpService(
	repo authrepo.StepUpRepository,
	mfa authrepo.MFARepository,
	settings authrepo.AuthSettingsRepository,
	users idrepo.UserRepository,
	totp authport.TOTPProvider,
	hasher idport.PasswordHasher,
	guard *authservice.LoginGuard,
	accessCtrl *idsvc.AccessControlService,
	cipher sharedport.SecretCipher,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
	countRes StepUpResourceCounter,
	syncPolicy DynamicPolicySyncer,
) *StepUpService {
	return &StepUpService{
		repo:       repo,
		mfa:        mfa,
		settings:   settings,
		users:      users,
		totp:       totp,
		hasher:     hasher,
		guard:      guard,
		accessCtrl: accessCtrl,
		cipher:     cipher,
		ids:        ids,
		clock:      clock,
		countRes:   countRes,
		syncPolicy: syncPolicy,
	}
}

// ActiveMap returns userID -> active Step-Up expiry for policy compilation and simulation.
func (s *StepUpService) ActiveMap(ctx context.Context) (map[string]time.Time, error) {
	if s == nil || s.repo == nil {
		return nil, nil
	}
	return s.repo.ActiveMap(ctx, s.clock.Now().UTC())
}

// Status returns the user's current data-plane Step-Up requirement and active pass status.
func (s *StepUpService) Status(ctx context.Context, userID string) (authmodel.StepUpStatus, error) {
	snap, err := s.settings.ReadSettings(ctx)
	if err != nil {
		return authmodel.StepUpStatus{}, err
	}
	now := s.clock.Now().UTC()
	globalReq := snap.SecurityPolicy.DataPlaneReAuthHours > 0
	protectedCount := 0
	if s.countRes != nil {
		if n, countErr := s.countRes(ctx, userID, globalReq); countErr == nil {
			protectedCount = n
		}
	}
	mfaEnabled := false
	if s.mfa != nil {
		if rec, found, mfaErr := s.mfa.GetUserMFA(ctx, userID); mfaErr == nil && found && rec.Enabled && rec.EncryptedSecret != "" {
			mfaEnabled = true
		}
	}
	st := authmodel.StepUpStatus{
		Required:               globalReq || protectedCount > 0,
		GlobalRequired:         globalReq,
		ProtectedResourceCount: protectedCount,
		MFAEnabled:             mfaEnabled,
		RequireMFA:             snap.SecurityPolicy.StepUpRequireMFA,
		TTLHours:               snap.SecurityPolicy.EffectiveStepUpTTLHours(),
	}
	if s.repo != nil {
		if g, found, err := s.repo.ActiveByUser(ctx, userID, now); err == nil && found {
			exp := g.ExpiresAt.UTC()
			st.Active = true
			st.ExpiresAt = &exp
		}
	}
	return st, nil
}

// Verify re-authenticates userID (via TOTP with atomic replay protection, or local password fallback when allowed),
// activates a Step-Up data-plane pass, and immediately synchronizes the dynamic firewall snapshot.
func (s *StepUpService) Verify(ctx context.Context, user idmodel.User, clientIP, code, password string) (authmodel.StepUpStatus, error) {
	now := s.clock.Now().UTC()
	limiterKey := "stepup:" + user.ID
	if s.guard != nil && !s.guard.Acquire(clientIP, limiterKey, now) {
		return authmodel.StepUpStatus{}, autherr.ErrRateLimited
	}
	outcome := "neutral"
	defer func() {
		if s.guard == nil {
			return
		}
		t := s.clock.Now().UTC()
		switch outcome {
		case "failed":
			s.guard.Release(clientIP, limiterKey, true, t)
		case "succeeded":
			s.guard.Release(clientIP, limiterKey, false, t)
		default:
			s.guard.ReleaseNeutral(clientIP, limiterKey)
		}
	}()

	snap, err := s.settings.ReadSettings(ctx)
	if err != nil {
		return authmodel.StepUpStatus{}, err
	}

	var mfaRec authmodel.MFARecord
	hasMFA := false
	if s.mfa != nil {
		rec, found, mfaErr := s.mfa.GetUserMFA(ctx, user.ID)
		if mfaErr != nil {
			return authmodel.StepUpStatus{}, mfaErr
		}
		if found && rec.Enabled && rec.EncryptedSecret != "" {
			mfaRec = rec
			hasMFA = true
		}
	}

	method := ""
	if hasMFA {
		if s.cipher == nil || !s.cipher.Configured() {
			return authmodel.StepUpStatus{}, autherr.ErrMFAUnavailable.WithMessage("服务端未配置主密钥，无法校验 2FA")
		}
		trimmedCode := strings.TrimSpace(code)
		if trimmedCode == "" {
			return authmodel.StepUpStatus{}, autherr.ErrInvalidCode.WithMessage("请输入 6 位动态验证码")
		}
		secret, decErr := s.cipher.Decrypt(mfaRec.EncryptedSecret)
		if decErr != nil {
			return authmodel.StepUpStatus{}, autherr.ErrMFAUnavailable.WithMessage("无法解密 2FA 密钥")
		}
		step, ok := s.totp.VerifyCode(secret, trimmedCode, now, mfaRec.LastUsedStep)
		if !ok {
			outcome = "failed"
			return authmodel.StepUpStatus{}, autherr.ErrInvalidCode.WithMessage("动态验证码错误或已使用")
		}
		advanced, advErr := s.mfa.VerifyAndConsumeTOTP(ctx, user.ID, step, now)
		if advErr != nil {
			return authmodel.StepUpStatus{}, advErr
		}
		if !advanced {
			outcome = "failed"
			return authmodel.StepUpStatus{}, autherr.ErrCodeReused
		}
		method = "totp"
	} else {
		if snap.SecurityPolicy.StepUpRequireMFA || user.Source != "" {
			return authmodel.StepUpStatus{}, autherr.ErrMFAEnrollmentReq
		}
		if strings.TrimSpace(password) == "" {
			return authmodel.StepUpStatus{}, autherr.ErrInvalidCode.WithMessage("请输入当前登录密码进行重认证")
		}
		hash, hashErr := s.users.PasswordHash(ctx, user.ID)
		if hashErr != nil {
			return authmodel.StepUpStatus{}, hashErr
		}
		if hash == "" || !s.hasher.Verify(hash, password) {
			outcome = "failed"
			return authmodel.StepUpStatus{}, autherr.ErrInvalidCode.WithMessage("登录密码错误")
		}
		method = "password"
	}

	outcome = "succeeded"
	ttlHours := snap.SecurityPolicy.EffectiveStepUpTTLHours()
	expiresAt := now.Add(time.Duration(ttlHours) * time.Hour)
	rawID, err := s.ids.NewHex(16)
	if err != nil {
		return authmodel.StepUpStatus{}, err
	}
	if err := s.repo.Create(ctx, authmodel.StepUpGrant{
		ID:             "su-" + rawID,
		UserID:         user.ID,
		GatewayID:      "default",
		VerifiedMethod: method,
		ClientIP:       clientIP,
		VerifiedAt:     now,
		ExpiresAt:      expiresAt,
	}); err != nil {
		return authmodel.StepUpStatus{}, err
	}
	_ = s.settings.RecordAudit(ctx, user.ID, fmt.Sprintf("stepup.verify %s method=%s ttl=%dh", user.ID, method, ttlHours))
	if s.syncPolicy != nil {
		_ = s.syncPolicy(ctx, user.ID, "stepup_verify")
	}
	return s.Status(ctx, user.ID)
}

// RevokeSelf allows a signed-in user to immediately lock their own Step-Up pass.
func (s *StepUpService) RevokeSelf(ctx context.Context, userID string) error {
	if err := s.repo.RevokeByUser(ctx, userID, userID, s.clock.Now().UTC()); err != nil {
		return err
	}
	_ = s.settings.RecordAudit(ctx, userID, "stepup.revoke "+userID)
	if s.syncPolicy != nil {
		_ = s.syncPolicy(ctx, userID, "stepup_revoke")
	}
	return nil
}

// ForceRevokeUser allows an authorized administrator to invalidate targetUserID's active Step-Up pass.
func (s *StepUpService) ForceRevokeUser(ctx context.Context, actor idmodel.User, targetUserID string) error {
	target, found, err := s.users.FindByID(ctx, targetUserID)
	if err != nil {
		return err
	}
	if !found || target.Deleted {
		return autherr.ErrAccountNotFound
	}
	if s.accessCtrl != nil {
		if err := s.accessCtrl.CanManageAccount(actor, target); err != nil {
			return sharederr.ErrForbidden.WithMessage("普通管理员不能操作其他管理员的数据面重认证状态")
		}
	}
	if err := s.repo.RevokeByUser(ctx, targetUserID, actor.ID, s.clock.Now().UTC()); err != nil {
		return err
	}
	_ = s.settings.RecordAudit(ctx, actor.ID, "stepup.revoke "+targetUserID)
	if s.syncPolicy != nil {
		_ = s.syncPolicy(ctx, actor.ID, "stepup_force_revoke")
	}
	return nil
}

// RevokeSilent invalidates Step-Up passes as a lifecycle side effect (password change, MFA reset, account lock).
func (s *StepUpService) RevokeSilent(ctx context.Context, userID, actorID string) {
	if s == nil || s.repo == nil || userID == "" {
		return
	}
	_ = s.repo.RevokeByUser(ctx, userID, actorID, s.clock.Now().UTC())
	if s.syncPolicy != nil {
		_ = s.syncPolicy(ctx, actorID, "stepup_lifecycle_revoke")
	}
}

// PurgeExpired removes old expired/revoked Step-Up rows older than 30 days.
func (s *StepUpService) PurgeExpired(ctx context.Context) {
	if s == nil || s.repo == nil {
		return
	}
	_ = s.repo.PurgeExpiredBefore(ctx, s.clock.Now().UTC().Add(-30*24*time.Hour))
}
