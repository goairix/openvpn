package service

import (
	"context"
	"crypto/subtle"
	"fmt"
	"slices"
	"strings"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authrepo "github.com/goairix/openvpn/internal/domain/auth/repository"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idrepo "github.com/goairix/openvpn/internal/domain/identity/repository"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

const (
	// MaxPersonalSyncTokensPerUser bounds active personal CLI sync tokens per account.
	MaxPersonalSyncTokensPerUser = 5
	// MaxAPITokenTTLDays bounds finite token expiration to 365 days (0 means no expiry).
	MaxAPITokenTTLDays = 365
	// tokenUsageTouchInterval throttles last_used_at DB writes under frequent polling.
	tokenUsageTouchInterval = 5 * time.Minute
)

// AuditWriter appends non-secret security audit records for API token lifecycle events.
type AuditWriter interface {
	RecordAudit(ctx context.Context, actor, action string) error
}

// APITokenService manages Service Account and Personal CLI Sync bearer tokens.
type APITokenService struct {
	repo  authrepo.APITokenRepository
	users idrepo.UserRepository
	audit AuditWriter
	ids   sharedport.IDGenerator
	clock sharedport.Clock
}

// NewAPITokenService constructs an APITokenService.
func NewAPITokenService(
	repo authrepo.APITokenRepository,
	users idrepo.UserRepository,
	audit AuditWriter,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *APITokenService {
	return &APITokenService{
		repo:  repo,
		users: users,
		audit: audit,
		ids:   ids,
		clock: clock,
	}
}

// ListServiceAccounts returns all Service Account token records (newest first).
func (s *APITokenService) ListServiceAccounts(ctx context.Context) ([]authmodel.APIToken, error) {
	return s.repo.ListByKind(ctx, authmodel.TokenKindServiceAccount, "")
}

// CreateServiceAccount issues a module-scoped Service Account token (never SuperAdmin).
// When readOnly is true, HTTP middleware blocks all mutating routes except pure simulation/preview endpoints.
func (s *APITokenService) CreateServiceAccount(
	ctx context.Context,
	actorID string,
	name string,
	modules []idmodel.Module,
	expiresInDays int,
	readOnly bool,
) (authmodel.IssuedAPIToken, error) {
	cleanName, err := validateTokenName(name)
	if err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	cleanMods, err := validateServiceAccountModules(modules)
	if err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	exp, err := computeTokenExpiry(s.clock.Now().UTC(), expiresInDays)
	if err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	idHex, err := s.ids.NewHex(8)
	if err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	secretHex, err := s.ids.NewHex(24)
	if err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	rawToken := authmodel.ServiceAccountTokenPrefix + secretHex
	prefix := rawToken[:min(14, len(rawToken))]
	tok := authmodel.APIToken{
		ID:          "tok-" + idHex,
		Kind:        authmodel.TokenKindServiceAccount,
		Name:        cleanName,
		TokenPrefix: prefix,
		TokenHash:   HashToken(rawToken),
		Modules:     cleanMods,
		ReadOnly:    readOnly,
		CreatedBy:   actorID,
		CreatedAt:   s.clock.Now().UTC(),
		ExpiresAt:   exp,
	}
	if err := s.repo.Create(ctx, tok); err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	s.recordAudit(ctx, actorID, fmt.Sprintf("api_token.create id=%s kind=service_account name=%s modules=%d readonly=%v", tok.ID, tok.Name, len(tok.Modules), tok.ReadOnly))
	return authmodel.IssuedAPIToken{Token: rawToken, Record: tok}, nil
}

// RotateServiceAccount replaces the secret of an active Service Account token and returns the new plaintext once.
func (s *APITokenService) RotateServiceAccount(ctx context.Context, actorID, id string) (authmodel.IssuedAPIToken, error) {
	rec, found, err := s.repo.GetByID(ctx, strings.TrimSpace(id))
	if err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	if !found || rec.Kind != authmodel.TokenKindServiceAccount {
		return authmodel.IssuedAPIToken{}, sharederr.ErrNotFound.WithMessage("API 令牌不存在")
	}
	if rec.RevokedAt != nil {
		return authmodel.IssuedAPIToken{}, sharederr.ErrConflict.WithMessage("已吊销的 API 令牌不能轮换")
	}
	secretHex, err := s.ids.NewHex(24)
	if err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	rawToken := authmodel.ServiceAccountTokenPrefix + secretHex
	prefix := rawToken[:min(14, len(rawToken))]
	newHash := HashToken(rawToken)
	if err := s.repo.RotateHash(ctx, rec.ID, prefix, newHash); err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	rec.TokenPrefix = prefix
	rec.TokenHash = newHash
	s.recordAudit(ctx, actorID, fmt.Sprintf("api_token.rotate id=%s name=%s", rec.ID, rec.Name))
	return authmodel.IssuedAPIToken{Token: rawToken, Record: rec}, nil
}

// RevokeServiceAccount permanently revokes one Service Account token.
func (s *APITokenService) RevokeServiceAccount(ctx context.Context, actorID, id string) error {
	rec, found, err := s.repo.GetByID(ctx, strings.TrimSpace(id))
	if err != nil {
		return err
	}
	if !found || rec.Kind != authmodel.TokenKindServiceAccount {
		return sharederr.ErrNotFound.WithMessage("API 令牌不存在")
	}
	if rec.RevokedAt != nil {
		return nil
	}
	if err := s.repo.Revoke(ctx, rec.ID, s.clock.Now().UTC()); err != nil {
		return err
	}
	s.recordAudit(ctx, actorID, fmt.Sprintf("api_token.revoke id=%s kind=service_account name=%s", rec.ID, rec.Name))
	return nil
}

// ListPersonalTokens returns all personal CLI sync tokens belonging to userID.
func (s *APITokenService) ListPersonalTokens(ctx context.Context, userID string) ([]authmodel.APIToken, error) {
	return s.repo.ListByKind(ctx, authmodel.TokenKindPersonalSync, userID)
}

// CreatePersonalToken issues a personal_sync token restricted to userID's self-service profile/device routes.
func (s *APITokenService) CreatePersonalToken(
	ctx context.Context,
	userID string,
	name string,
	expiresInDays int,
) (authmodel.IssuedAPIToken, error) {
	cleanName, err := validateTokenName(name)
	if err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	now := s.clock.Now().UTC()
	active, err := s.repo.CountActivePersonal(ctx, userID, now)
	if err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	if active >= MaxPersonalSyncTokensPerUser {
		return authmodel.IssuedAPIToken{}, sharederr.ErrValidation.WithMessage(
			fmt.Sprintf("个人 CLI 同步令牌数量已达上限（最多 %d 个活跃令牌），请先吊销旧令牌", MaxPersonalSyncTokensPerUser),
		)
	}
	exp, err := computeTokenExpiry(now, expiresInDays)
	if err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	idHex, err := s.ids.NewHex(8)
	if err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	secretHex, err := s.ids.NewHex(24)
	if err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	rawToken := authmodel.PersonalSyncTokenPrefix + secretHex
	prefix := rawToken[:min(14, len(rawToken))]
	tok := authmodel.APIToken{
		ID:          "tok-" + idHex,
		Kind:        authmodel.TokenKindPersonalSync,
		Name:        cleanName,
		OwnerUserID: userID,
		TokenPrefix: prefix,
		TokenHash:   HashToken(rawToken),
		CreatedBy:   userID,
		CreatedAt:   now,
		ExpiresAt:   exp,
	}
	if err := s.repo.Create(ctx, tok); err != nil {
		return authmodel.IssuedAPIToken{}, err
	}
	s.recordAudit(ctx, userID, fmt.Sprintf("api_token.create id=%s kind=personal_sync name=%s", tok.ID, tok.Name))
	return authmodel.IssuedAPIToken{Token: rawToken, Record: tok}, nil
}

// RevokePersonalToken revokes one personal_sync token belonging to userID.
func (s *APITokenService) RevokePersonalToken(ctx context.Context, userID, id string) error {
	rec, found, err := s.repo.GetByID(ctx, strings.TrimSpace(id))
	if err != nil {
		return err
	}
	if !found || rec.Kind != authmodel.TokenKindPersonalSync || rec.OwnerUserID != userID {
		return sharederr.ErrNotFound.WithMessage("同步令牌不存在")
	}
	if rec.RevokedAt != nil {
		return nil
	}
	if err := s.repo.Revoke(ctx, rec.ID, s.clock.Now().UTC()); err != nil {
		return err
	}
	s.recordAudit(ctx, userID, fmt.Sprintf("api_token.revoke id=%s kind=personal_sync name=%s", rec.ID, rec.Name))
	return nil
}

// AuthenticateBearer validates a raw Bearer token and constructs the scoped AuthenticatedSession.
func (s *APITokenService) AuthenticateBearer(
	ctx context.Context,
	rawToken string,
	clientIP string,
) (AuthenticatedSession, authmodel.APITokenKind, bool, error) {
	rawToken = strings.TrimSpace(rawToken)
	if !strings.HasPrefix(rawToken, authmodel.ServiceAccountTokenPrefix) &&
		!strings.HasPrefix(rawToken, authmodel.PersonalSyncTokenPrefix) {
		return AuthenticatedSession{}, "", false, nil
	}
	digest := HashToken(rawToken)
	rec, found, err := s.repo.LookupByHash(ctx, digest)
	if err != nil {
		return AuthenticatedSession{}, "", false, err
	}
	if !found || subtle.ConstantTimeCompare([]byte(rec.TokenHash), []byte(digest)) != 1 {
		return AuthenticatedSession{}, "", false, nil
	}
	now := s.clock.Now().UTC()
	if !rec.Active(now) {
		return AuthenticatedSession{}, "", false, nil
	}

	var sess AuthenticatedSession
	switch rec.Kind {
	case authmodel.TokenKindServiceAccount:
		// Service Account tokens NEVER receive SuperAdmin privilege; module RBAC governs every route.
		sess = AuthenticatedSession{
			User: idmodel.User{
				ID:          "sa:" + rec.ID,
				Username:    "sa:" + rec.Name,
				DisplayName: "SA: " + rec.Name,
				Admin:       true,
				SuperAdmin:  false,
				Modules:     slices.Clone(rec.Modules),
				Enabled:     true,
			},
			Realm:    authmodel.RealmAdmin,
			ReadOnly: rec.ReadOnly,
		}
	case authmodel.TokenKindPersonalSync:
		user, foundUser, userErr := s.users.FindByID(ctx, rec.OwnerUserID)
		if userErr != nil {
			return AuthenticatedSession{}, "", false, userErr
		}
		if !foundUser || !user.Enabled || user.Deleted || user.SourceDisabled {
			return AuthenticatedSession{}, "", false, nil
		}
		sess = AuthenticatedSession{
			User:  user,
			Realm: authmodel.RealmPersonal,
		}
	default:
		return AuthenticatedSession{}, "", false, nil
	}

	if rec.LastUsedAt == nil || now.Sub(*rec.LastUsedAt) >= tokenUsageTouchInterval || rec.LastUsedIP != clientIP {
		_ = s.repo.TouchUsage(ctx, rec.ID, now, clientIP)
	}
	return sess, rec.Kind, true, nil
}

func (s *APITokenService) recordAudit(ctx context.Context, actor, action string) {
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actor, action)
	}
}

func validateTokenName(name string) (string, error) {
	clean := strings.TrimSpace(name)
	if clean == "" || len(clean) > 64 || strings.ContainsAny(clean, "\r\n\t") {
		return "", sharederr.ErrValidation.WithMessage("令牌名称不能为空且不超过 64 个字符")
	}
	return clean, nil
}

func validateServiceAccountModules(modules []idmodel.Module) ([]idmodel.Module, error) {
	if len(modules) == 0 {
		return nil, sharederr.ErrValidation.WithMessage("Service Account 令牌至少需要选择一个管理模块权限")
	}
	out := make([]idmodel.Module, 0, len(modules))
	for _, m := range modules {
		if !m.Valid() {
			return nil, sharederr.ErrValidation.WithMessage(fmt.Sprintf("不支持的模块权限 %q", m))
		}
		if !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	slices.Sort(out)
	return out, nil
}

func computeTokenExpiry(now time.Time, expiresInDays int) (*time.Time, error) {
	if expiresInDays < 0 || expiresInDays > MaxAPITokenTTLDays {
		return nil, sharederr.ErrValidation.WithMessage(fmt.Sprintf("有效期须为 0（永不过期）或 1–%d 天", MaxAPITokenTTLDays))
	}
	if expiresInDays == 0 {
		return nil, nil
	}
	exp := now.Add(time.Duration(expiresInDays) * 24 * time.Hour)
	return &exp, nil
}
