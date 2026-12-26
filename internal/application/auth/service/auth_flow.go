package service

import (
	"context"
	stderrors "errors"
	"strings"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authrepo "github.com/goairix/openvpn/internal/domain/auth/repository"
	authsvc "github.com/goairix/openvpn/internal/domain/auth/service"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idport "github.com/goairix/openvpn/internal/domain/identity/port"
	idrepo "github.com/goairix/openvpn/internal/domain/identity/repository"
	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// LDAPCredentialVerifier validates LDAP user credentials against the configured directory.
type LDAPCredentialVerifier interface {
	AuthenticateLDAP(ctx context.Context, username, externalID, password string) error
	LDAPSourceID(ctx context.Context) (string, error)
}

// AuthenticatedSession represents a live validated session and its principal.
type AuthenticatedSession struct {
	Token              string
	Realm              authmodel.SessionRealm
	CSRF               string
	User               idmodel.User
	MustChangePassword bool
	MFAEnabled         bool
	MFASetupRequired   bool
	// ReadOnly is true for read-only Service Account Bearer tokens; middleware blocks mutating routes.
	ReadOnly bool
}

// LoginResult is returned by AuthFlowService.Login.
type LoginResult struct {
	MFARequired    bool
	ChallengeToken string
	Session        AuthenticatedSession
}

// PasswordChangeResult is returned by AuthFlowService.ChangeOwnPassword.
type PasswordChangeResult struct {
	SessionToken string
	CSRF         string
	User         idmodel.User
}

// AuthFlowService orchestrates login, TOTP session issuance, session validation, logout, and self-service password change.
type AuthFlowService struct {
	users    idrepo.UserRepository
	settings authrepo.AuthSettingsRepository
	uow      sharedport.PolicyUnitOfWork
	sessions *SessionService
	mfa      *MFAService
	limiter  *authsvc.LoginGuard
	pwPolicy *idsvc.PasswordPolicyService
	hasher   idport.PasswordHasher
	ldap     LDAPCredentialVerifier
	ids      sharedport.IDGenerator
	clock    sharedport.Clock
}

// NewAuthFlowService constructs an AuthFlowService.
func NewAuthFlowService(
	users idrepo.UserRepository,
	settings authrepo.AuthSettingsRepository,
	uow sharedport.PolicyUnitOfWork,
	sessions *SessionService,
	mfa *MFAService,
	limiter *authsvc.LoginGuard,
	pwPolicy *idsvc.PasswordPolicyService,
	hasher idport.PasswordHasher,
	ldap LDAPCredentialVerifier,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *AuthFlowService {
	return &AuthFlowService{
		users:    users,
		settings: settings,
		uow:      uow,
		sessions: sessions,
		mfa:      mfa,
		limiter:  limiter,
		pwPolicy: pwPolicy,
		hasher:   hasher,
		ldap:     ldap,
		ids:      ids,
		clock:    clock,
	}
}

// LookupSession validates the opaque session token against the session store without reading business state.
func (s *AuthFlowService) LookupSession(
	ctx context.Context,
	realm authmodel.SessionRealm,
	token string,
) (authmodel.SessionRecord, bool) {
	if token == "" {
		return authmodel.SessionRecord{}, false
	}
	return s.sessions.Validate(ctx, realm, token)
}

// ResolvePrincipal verifies live user status, password hash consistency, and MFA requirements for a looked-up session.
func (s *AuthFlowService) ResolvePrincipal(
	ctx context.Context,
	rec authmodel.SessionRecord,
	token string,
) (AuthenticatedSession, bool, error) {
	user, found, err := s.users.FindByID(ctx, rec.UserID)
	if err != nil {
		return AuthenticatedSession{}, false, err
	}
	storedHash, err := s.users.PasswordHash(ctx, rec.UserID)
	if err != nil {
		return AuthenticatedSession{}, false, err
	}
	if !found || user.Deleted || !user.Enabled || user.SourceDisabled || storedHash != rec.PasswordHash {
		_ = s.sessions.Delete(ctx, token)
		return AuthenticatedSession{}, false, nil
	}
	mfaEnabled := false
	if s.mfa != nil {
		mfaEnabled, err = s.mfa.IsEnabled(ctx, user.ID)
		if err != nil {
			return AuthenticatedSession{}, false, err
		}
	}
	settingsSnap, err := s.settings.ReadSettings(ctx)
	if err != nil {
		return AuthenticatedSession{}, false, err
	}
	return AuthenticatedSession{
		Token:              token,
		Realm:              rec.Realm,
		CSRF:               rec.CSRF,
		User:               user,
		MustChangePassword: user.MustChangePassword,
		MFAEnabled:         mfaEnabled,
		MFASetupRequired:   user.Admin && settingsSnap.SecurityPolicy.RequireAdminMFA && !mfaEnabled,
	}, true, nil
}

// Login authenticates a local or LDAP user and either issues an MFA challenge or creates a session.
func (s *AuthFlowService) Login(
	ctx context.Context,
	realm authmodel.SessionRealm,
	username, password, source, clientIP string,
) (LoginResult, error) {
	if source != "" && source != "local" && source != "ldap" {
		return LoginResult{}, sharederr.ErrValidation.WithMessage("未知的登录来源")
	}
	if !s.limiter.Acquire(clientIP, username, s.clock.Now()) {
		return LoginResult{}, sharederr.ErrRateLimited.WithMessage("登录尝试过于频繁，请稍后重试")
	}
	authFailed := false
	defer func() {
		s.limiter.Release(clientIP, username, authFailed, s.clock.Now())
	}()

	users, err := s.users.ListUsers(ctx)
	if err != nil {
		return LoginResult{}, err
	}
	var matched idmodel.User
	var initialHash string
	var found bool

	if source == "ldap" {
		if s.ldap != nil {
			ldapSourceID, srcErr := s.ldap.LDAPSourceID(ctx)
			if srcErr == nil && ldapSourceID != "" {
				trimmed := strings.TrimSpace(username)
				for _, u := range users {
					if u.Source == ldapSourceID && !u.Deleted && u.Enabled && !u.SourceDisabled && strings.EqualFold(u.Username, trimmed) {
						authCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
						bindErr := s.ldap.AuthenticateLDAP(authCtx, u.Username, u.ExternalID, password)
						cancel()
						if bindErr == nil {
							matched = u
							initialHash, _ = s.users.PasswordHash(ctx, u.ID)
							found = true
						}
						break
					}
				}
			}
		}
	} else {
		targetID := "local:" + strings.ToLower(strings.TrimSpace(username))
		checked := false
		for _, u := range users {
			if u.ID == targetID && u.Source == "" && !u.Deleted && u.Enabled && !u.SourceDisabled {
				hash, hErr := s.users.PasswordHash(ctx, u.ID)
				checked = true
				if hErr == nil && hash != "" && s.hasher.Verify(hash, password) {
					matched = u
					initialHash = hash
					found = true
				}
				break
			}
		}
		if !checked {
			s.hasher.VerifyDummy(password)
		}
	}

	if !found {
		authFailed = true
		return LoginResult{}, sharederr.ErrUnauthorized.WithMessage("账号或密码错误")
	}

	// Re-verify user state & password hash consistency after auth completes.
	current, ok, err := s.users.FindByID(ctx, matched.ID)
	if err != nil {
		return LoginResult{}, err
	}
	currentHash, err := s.users.PasswordHash(ctx, matched.ID)
	if err != nil {
		return LoginResult{}, err
	}
	if !ok || current.Deleted || !current.Enabled || current.SourceDisabled || currentHash != initialHash {
		return LoginResult{}, sharederr.ErrUnauthorized.WithMessage("账号或密码错误")
	}

	mfaEnabled := false
	if s.mfa != nil {
		mfaEnabled, err = s.mfa.IsEnabled(ctx, current.ID)
		if err != nil {
			return LoginResult{}, err
		}
	}
	if mfaEnabled {
		challengeToken, err := s.mfa.IssueChallenge(ctx, realm, current.ID, clientIP)
		if err != nil {
			return LoginResult{}, err
		}
		return LoginResult{
			MFARequired:    true,
			ChallengeToken: challengeToken,
		}, nil
	}

	sess, err := s.issueSession(ctx, realm, current, currentHash, false)
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Session: sess}, nil
}

// CompleteMFALogin creates a full login session after MFAService verifies a pending challenge.
func (s *AuthFlowService) CompleteMFALogin(
	ctx context.Context,
	realm authmodel.SessionRealm,
	userID string,
) (AuthenticatedSession, error) {
	user, ok, err := s.users.FindByID(ctx, userID)
	if err != nil {
		return AuthenticatedSession{}, err
	}
	if !ok || user.Deleted || !user.Enabled || user.SourceDisabled {
		return AuthenticatedSession{}, sharederr.ErrUnauthorized.WithMessage("账号不可用")
	}
	hash, err := s.users.PasswordHash(ctx, user.ID)
	if err != nil {
		return AuthenticatedSession{}, err
	}
	return s.issueSession(ctx, realm, user, hash, true)
}

// Logout deletes the session associated with token.
func (s *AuthFlowService) Logout(ctx context.Context, token string) error {
	if err := s.sessions.Delete(ctx, token); err != nil {
		return sharederr.ErrInternal.WithMessageWrap("退出登录失败，请稍后重试", err)
	}
	return nil
}

// ChangeOwnPassword verifies currentPassword, updates the local password hash, rotates sessions, and clears MFA challenges.
func (s *AuthFlowService) ChangeOwnPassword(
	ctx context.Context,
	realm authmodel.SessionRealm,
	user idmodel.User,
	currentPassword, newPassword, clientIP string,
) (PasswordChangeResult, error) {
	if user.Source != "" {
		return PasswordChangeResult{}, sharederr.ErrValidation.WithMessage("仅本地账号支持在平台内修改密码")
	}
	if newPassword == currentPassword {
		return PasswordChangeResult{}, sharederr.ErrValidation.WithMessage("新密码不能与当前密码相同")
	}
	if err := s.pwPolicy.ValidateLocalPassword(newPassword); err != nil {
		return PasswordChangeResult{}, err
	}
	limiterKey := "pwchange:" + user.ID
	if !s.limiter.Acquire(clientIP, limiterKey, s.clock.Now()) {
		return PasswordChangeResult{}, sharederr.ErrRateLimited.WithMessage("密码验证尝试过于频繁，请稍后重试")
	}
	outcome := "neutral"
	defer func() {
		switch outcome {
		case "failed":
			s.limiter.Release(clientIP, limiterKey, true, s.clock.Now())
		case "succeeded":
			s.limiter.Release(clientIP, limiterKey, false, s.clock.Now())
		default:
			s.limiter.ReleaseNeutral(clientIP, limiterKey)
		}
	}()

	var newHash string
	errCurrent := stderrors.New("current password mismatch")
	err := s.uow.WithinPolicyTx(ctx, user.ID, "user.password.change "+user.ID, func(txCtx context.Context) error {
		cur, ok, err := s.users.FindByID(txCtx, user.ID)
		if err != nil {
			return err
		}
		if !ok || cur.Deleted || !cur.Enabled || cur.Source != "" {
			return sharederr.ErrValidation.WithMessage("仅启用的本地账号支持修改密码")
		}
		existingHash, err := s.users.PasswordHash(txCtx, user.ID)
		if err != nil {
			return err
		}
		if existingHash == "" || !s.hasher.Verify(existingHash, currentPassword) {
			return errCurrent
		}
		hashed, err := s.hasher.Hash(newPassword)
		if err != nil {
			return err
		}
		newHash = hashed
		if err := s.users.SetPasswordHash(txCtx, user.ID, hashed); err != nil {
			return err
		}
		cur.MustChangePassword = false
		return s.users.SaveUser(txCtx, cur)
	})
	if err != nil {
		if stderrors.Is(err, errCurrent) {
			outcome = "failed"
			return PasswordChangeResult{}, sharederr.ErrValidation.WithMessage("当前密码错误")
		}
		return PasswordChangeResult{}, err
	}
	outcome = "succeeded"

	newToken, err := s.ids.NewHex(32)
	if err != nil {
		return PasswordChangeResult{}, err
	}
	newCSRF, err := s.ids.NewHex(32)
	if err != nil {
		return PasswordChangeResult{}, err
	}
	now := s.clock.Now()
	if err := s.sessions.RotateUserSession(ctx, user.ID, newToken, authmodel.SessionRecord{
		Realm:        realm,
		UserID:       user.ID,
		PasswordHash: newHash,
		CSRF:         newCSRF,
		ExpiresAt:    now.Add(8 * time.Hour).UTC(),
		CreatedAt:    now.UTC(),
	}); err != nil {
		return PasswordChangeResult{}, err
	}
	if s.mfa != nil {
		s.mfa.DeleteUserChallenges(ctx, user.ID)
	}
	user.MustChangePassword = false
	return PasswordChangeResult{
		SessionToken: newToken,
		CSRF:         newCSRF,
		User:         user,
	}, nil
}

func (s *AuthFlowService) issueSession(
	ctx context.Context,
	realm authmodel.SessionRealm,
	user idmodel.User,
	passwordHash string,
	mfaEnabled bool,
) (AuthenticatedSession, error) {
	token, err := s.ids.NewHex(32)
	if err != nil {
		return AuthenticatedSession{}, err
	}
	csrf, err := s.ids.NewHex(32)
	if err != nil {
		return AuthenticatedSession{}, err
	}
	now := s.clock.Now()
	if err := s.sessions.Save(ctx, token, authmodel.SessionRecord{
		Realm:        realm,
		UserID:       user.ID,
		PasswordHash: passwordHash,
		CSRF:         csrf,
		ExpiresAt:    now.Add(8 * time.Hour).UTC(),
		CreatedAt:    now.UTC(),
	}); err != nil {
		return AuthenticatedSession{}, err
	}
	settingsSnap, err := s.settings.ReadSettings(ctx)
	if err != nil {
		return AuthenticatedSession{}, err
	}
	return AuthenticatedSession{
		Token:              token,
		Realm:              realm,
		CSRF:               csrf,
		User:               user,
		MustChangePassword: user.MustChangePassword,
		MFAEnabled:         mfaEnabled,
		MFASetupRequired:   user.Admin && settingsSnap.SecurityPolicy.RequireAdminMFA && !mfaEnabled,
	}, nil
}
