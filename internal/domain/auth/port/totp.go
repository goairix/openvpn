// Package port defines outbound infrastructure ports for TOTP and OIDC cryptography/protocols.
package port

import "time"

// TOTPProvider implements RFC 6238 TOTP generation/verification and recovery code management.
type TOTPProvider interface {
	GenerateSecret() (string, error)
	BuildOTPAuthURI(issuer, accountName, secret string) string
	VerifyCode(secret, code string, now time.Time, lastUsedStep int64) (matchedStep int64, ok bool)
	GenerateRecoveryCodes(count int) (plain []string, hashes []string, err error)
	HashRecoveryCode(code string) string
}
