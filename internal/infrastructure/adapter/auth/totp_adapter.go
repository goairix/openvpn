// Package auth provides infrastructure adapters for TOTP cryptography and OIDC protocol flows.
package auth

import (
	"time"

	authport "github.com/goairix/openvpn/internal/domain/auth/port"
	legacyauth "github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
)

type totpAdapter struct{}

var _ authport.TOTPProvider = (*totpAdapter)(nil)

// NewTOTPAdapter returns a TOTPProvider backed by internal/auth TOTP helpers.
func NewTOTPAdapter() authport.TOTPProvider {
	return &totpAdapter{}
}

func (a *totpAdapter) GenerateSecret() (string, error) {
	return legacyauth.GenerateTOTPSecret()
}

func (a *totpAdapter) BuildOTPAuthURI(issuer, accountName, secret string) string {
	return legacyauth.BuildOTPAuthURI(issuer, accountName, secret)
}

func (a *totpAdapter) VerifyCode(secret, code string, now time.Time, lastUsedStep int64) (int64, bool) {
	return legacyauth.VerifyTOTPCode(secret, code, now, lastUsedStep)
}

func (a *totpAdapter) GenerateRecoveryCodes(count int) ([]string, []string, error) {
	return legacyauth.GenerateRecoveryCodes(count)
}

func (a *totpAdapter) HashRecoveryCode(code string) string {
	return legacyauth.HashRecoveryCode(code)
}
