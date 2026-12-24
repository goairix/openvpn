package service

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authport "github.com/goairix/openvpn/internal/domain/auth/port"
	authrepo "github.com/goairix/openvpn/internal/domain/auth/repository"
	authsvc "github.com/goairix/openvpn/internal/domain/auth/service"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idrepo "github.com/goairix/openvpn/internal/domain/identity/repository"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

const (
	// MaxPasskeysPerUser caps how many WebAuthn credentials one account may register.
	MaxPasskeysPerUser = 10
	challengeTTL       = 5 * time.Minute
)

type webAuthnChallenge struct {
	purpose   string // "register" | "login"
	userID    string
	realm     authmodel.SessionRealm
	rpID      string
	origin    string
	expiresAt time.Time
}

// WebAuthnService orchestrates Passkey / FIDO2 hardware security key registration and passwordless login.
type WebAuthnService struct {
	repo     authrepo.WebAuthnRepository
	users    idrepo.UserRepository
	verifier authport.WebAuthnVerifier
	flow     *AuthFlowService
	limiter  *authsvc.LoginGuard
	audit    AuditWriter
	ids      sharedport.IDGenerator
	clock    sharedport.Clock

	mu         sync.Mutex
	challenges map[string]webAuthnChallenge
}

// NewWebAuthnService constructs a WebAuthnService.
func NewWebAuthnService(
	repo authrepo.WebAuthnRepository,
	users idrepo.UserRepository,
	verifier authport.WebAuthnVerifier,
	flow *AuthFlowService,
	limiter *authsvc.LoginGuard,
	audit AuditWriter,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *WebAuthnService {
	return &WebAuthnService{
		repo:       repo,
		users:      users,
		verifier:   verifier,
		flow:       flow,
		limiter:    limiter,
		audit:      audit,
		ids:        ids,
		clock:      clock,
		challenges: make(map[string]webAuthnChallenge),
	}
}

// ListCredentials returns all registered Passkeys belonging to userID.
func (s *WebAuthnService) ListCredentials(ctx context.Context, userID string) ([]authmodel.WebAuthnCredential, error) {
	return s.repo.ListByUser(ctx, userID)
}

// BeginRegistration generates PublicKeyCredentialCreationOptions for navigator.credentials.create().
func (s *WebAuthnService) BeginRegistration(
	ctx context.Context,
	user idmodel.User,
	rpID, origin string,
) (map[string]any, error) {
	existing, err := s.repo.ListByUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if len(existing) >= MaxPasskeysPerUser {
		return nil, sharederr.ErrValidation.WithMessage(
			fmt.Sprintf("通行密钥数量已达上限（最多 %d 把），请先删除旧密钥", MaxPasskeysPerUser),
		)
	}
	challenge, err := s.issueChallenge(webAuthnChallenge{
		purpose:   "register",
		userID:    user.ID,
		rpID:      rpID,
		origin:    origin,
		expiresAt: s.clock.Now().UTC().Add(challengeTTL),
	})
	if err != nil {
		return nil, err
	}

	exclude := make([]map[string]any, 0, len(existing))
	for _, c := range existing {
		exclude = append(exclude, map[string]any{
			"type": "public-key",
			"id":   c.CredentialID,
		})
	}
	displayName := user.DisplayName
	if displayName == "" {
		displayName = user.Username
	}
	return map[string]any{
		"challenge": challenge,
		"rp": map[string]any{
			"id":   rpID,
			"name": "GoAirix VPN",
		},
		"user": map[string]any{
			"id":          base64.RawURLEncoding.EncodeToString([]byte(user.ID)),
			"name":        user.Username,
			"displayName": displayName,
		},
		"pubKeyCredParams": []map[string]any{
			{"type": "public-key", "alg": -7},   // ES256
			{"type": "public-key", "alg": -8},   // EdDSA
			{"type": "public-key", "alg": -257}, // RS256
		},
		"timeout":            300000,
		"attestation":        "none",
		"excludeCredentials": exclude,
		"authenticatorSelection": map[string]any{
			"residentKey":      "preferred",
			"userVerification": "preferred",
		},
	}, nil
}

// FinishRegistration verifies a WebAuthn registration response and persists the public key.
func (s *WebAuthnService) FinishRegistration(
	ctx context.Context,
	userID, name, challenge, clientDataJSONB64, attestationObjectB64 string,
	transports []string,
) (authmodel.WebAuthnCredential, error) {
	ch, ok := s.consumeChallenge(challenge, "register")
	if !ok || ch.userID != userID {
		return authmodel.WebAuthnCredential{}, sharederr.ErrValidation.WithMessage("通行密钥注册挑战已失效或已过期，请重试")
	}
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		cleanName = "安全密钥"
	}
	if len(cleanName) > 64 {
		return authmodel.WebAuthnCredential{}, sharederr.ErrValidation.WithMessage("密钥名称不能超过 64 个字符")
	}

	verified, err := s.verifier.VerifyRegistration(challenge, ch.origin, ch.rpID, clientDataJSONB64, attestationObjectB64)
	if err != nil {
		return authmodel.WebAuthnCredential{}, sharederr.ErrValidation.WithMessageWrap("通行密钥验签失败: "+err.Error(), err)
	}
	idHex, err := s.ids.NewHex(8)
	if err != nil {
		return authmodel.WebAuthnCredential{}, err
	}
	cred := authmodel.WebAuthnCredential{
		ID:            "pk-" + idHex,
		UserID:        userID,
		Name:          cleanName,
		CredentialID:  verified.CredentialID,
		PublicKeyCOSE: verified.PublicKeyCOSE,
		Algorithm:     verified.Algorithm,
		SignCount:     verified.SignCount,
		Transports:    transports,
		CreatedAt:     s.clock.Now().UTC(),
	}
	if err := s.repo.Create(ctx, cred); err != nil {
		return authmodel.WebAuthnCredential{}, err
	}
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, userID, fmt.Sprintf("webauthn.register id=%s name=%s alg=%d", cred.ID, cred.Name, cred.Algorithm))
	}
	return cred, nil
}

// DeleteCredential removes one registered Passkey owned by userID.
func (s *WebAuthnService) DeleteCredential(ctx context.Context, userID, id string) error {
	cred, found, err := s.repo.GetByID(ctx, strings.TrimSpace(id))
	if err != nil {
		return err
	}
	if !found || cred.UserID != userID {
		return sharederr.ErrNotFound.WithMessage("通行密钥不存在")
	}
	if err := s.repo.Delete(ctx, cred.ID); err != nil {
		return err
	}
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, userID, fmt.Sprintf("webauthn.delete id=%s name=%s", cred.ID, cred.Name))
	}
	return nil
}

// BeginLogin generates PublicKeyCredentialRequestOptions for passwordless Passkey login (discoverable or username-scoped).
func (s *WebAuthnService) BeginLogin(
	ctx context.Context,
	realm authmodel.SessionRealm,
	username, rpID, origin string,
) (map[string]any, error) {
	challenge, err := s.issueChallenge(webAuthnChallenge{
		purpose:   "login",
		realm:     realm,
		rpID:      rpID,
		origin:    origin,
		expiresAt: s.clock.Now().UTC().Add(challengeTTL),
	})
	if err != nil {
		return nil, err
	}

	opts := map[string]any{
		"challenge":        challenge,
		"rpId":             rpID,
		"timeout":          300000,
		"userVerification": "preferred",
	}
	trimmed := strings.TrimSpace(username)
	if trimmed != "" {
		users, err := s.users.ListUsers(ctx)
		if err == nil {
			allow := make([]map[string]any, 0)
			for _, u := range users {
				if !u.Deleted && u.Enabled && !u.SourceDisabled && strings.EqualFold(u.Username, trimmed) {
					creds, cerr := s.repo.ListByUser(ctx, u.ID)
					if cerr == nil {
						for _, c := range creds {
							allow = append(allow, map[string]any{
								"type": "public-key",
								"id":   c.CredentialID,
							})
						}
					}
				}
			}
			if len(allow) > 0 {
				opts["allowCredentials"] = allow
			}
		}
	}
	return opts, nil
}

// FinishLogin verifies a WebAuthn assertion response and issues a full MFA-satisfied login session.
func (s *WebAuthnService) FinishLogin(
	ctx context.Context,
	realm authmodel.SessionRealm,
	challenge, credentialID, clientDataJSONB64, authenticatorDataB64, signatureB64, clientIP string,
) (AuthenticatedSession, error) {
	limiterKey := "webauthn:" + strings.TrimSpace(credentialID)
	if s.limiter != nil && !s.limiter.Acquire(clientIP, limiterKey, s.clock.Now()) {
		return AuthenticatedSession{}, sharederr.ErrRateLimited.WithMessage("通行密钥验证尝试过于频繁，请稍后重试")
	}
	failed := true
	defer func() {
		if s.limiter != nil {
			s.limiter.Release(clientIP, limiterKey, failed, s.clock.Now())
		}
	}()

	ch, ok := s.consumeChallenge(challenge, "login")
	if !ok || ch.realm != realm {
		return AuthenticatedSession{}, sharederr.ErrUnauthorized.WithMessage("登录挑战已失效或已过期，请重试")
	}
	cred, found, err := s.repo.GetByCredentialID(ctx, strings.TrimSpace(credentialID))
	if err != nil {
		return AuthenticatedSession{}, err
	}
	if !found {
		return AuthenticatedSession{}, sharederr.ErrUnauthorized.WithMessage("未找到匹配的通行密钥")
	}
	newCount, err := s.verifier.VerifyAssertion(
		challenge, ch.origin, ch.rpID,
		clientDataJSONB64, authenticatorDataB64, signatureB64,
		cred.PublicKeyCOSE, cred.SignCount,
	)
	if err != nil {
		return AuthenticatedSession{}, sharederr.ErrUnauthorized.WithMessage("通行密钥验签失败")
	}
	sess, err := s.flow.CompleteMFALogin(ctx, realm, cred.UserID)
	if err != nil {
		return AuthenticatedSession{}, err
	}
	failed = false
	_ = s.repo.UpdateSignCount(ctx, cred.ID, newCount, s.clock.Now().UTC())
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, cred.UserID, fmt.Sprintf("webauthn.login id=%s name=%s", cred.ID, cred.Name))
	}
	return sess, nil
}

func (s *WebAuthnService) issueChallenge(meta webAuthnChallenge) (string, error) {
	rawHex, err := s.ids.NewHex(32)
	if err != nil {
		return "", err
	}
	challenge := base64.RawURLEncoding.EncodeToString([]byte(rawHex[:32]))
	now := s.clock.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.challenges {
		if now.After(v.expiresAt) {
			delete(s.challenges, k)
		}
	}
	if len(s.challenges) >= 2048 {
		return "", sharederr.ErrRateLimited.WithMessage("当前待处理的通行密钥挑战过多，请稍后重试")
	}
	s.challenges[challenge] = meta
	return challenge, nil
}

func (s *WebAuthnService) consumeChallenge(challenge, wantPurpose string) (webAuthnChallenge, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.challenges[challenge]
	if !ok {
		return webAuthnChallenge{}, false
	}
	delete(s.challenges, challenge)
	if ch.purpose != wantPurpose || s.clock.Now().UTC().After(ch.expiresAt) {
		return webAuthnChallenge{}, false
	}
	return ch, true
}
