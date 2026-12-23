package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// TOTPPeriodSeconds is the standard RFC 6238 30-second time step.
	TOTPPeriodSeconds = 30
	// RecoveryCodeCount is the number of one-time recovery codes generated per account.
	RecoveryCodeCount = 8
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret creates a 160-bit random Base32 TOTP secret without padding.
func GenerateTOTPSecret() (string, error) {
	var raw [20]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base32NoPad.EncodeToString(raw[:]), nil
}

// BuildOTPAuthURI renders a standard otpauth://totp URI compatible with authenticator apps.
func BuildOTPAuthURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	params := url.Values{}
	params.Set("secret", strings.ToUpper(strings.TrimSpace(secret)))
	params.Set("issuer", issuer)
	params.Set("algorithm", "SHA1")
	params.Set("digits", "6")
	params.Set("period", "30")
	return "otpauth://totp/" + label + "?" + params.Encode()
}

// GenerateTOTPCode computes the 6-digit RFC 6238 code for secret at timestamp at.
func GenerateTOTPCode(secret string, at time.Time) (string, error) {
	step := at.Unix() / TOTPPeriodSeconds
	return totpAtStep(secret, step)
}

func totpAtStep(secret string, step int64) (string, error) {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32NoPad.DecodeString(normalized)
	if err != nil {
		return "", fmt.Errorf("invalid TOTP secret: %w", err)
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	truncated := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", truncated%1000000), nil
}

// VerifyTOTPCode validates a 6-digit code within a ±1 time-step window and rejects
// any step <= lastUsedStep to prevent code replay.
func VerifyTOTPCode(secret, code string, now time.Time, lastUsedStep int64) (int64, bool) {
	clean := strings.TrimSpace(code)
	if len(clean) != 6 {
		return 0, false
	}
	currentStep := now.Unix() / TOTPPeriodSeconds
	for _, delta := range []int64{-1, 0, 1} {
		step := currentStep + delta
		if step <= lastUsedStep {
			continue
		}
		expected, err := totpAtStep(secret, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(expected), []byte(clean)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// GenerateRecoveryCodes generates count high-entropy (72-bit) single-use recovery codes
// formatted as XXXXX-XXXXX-XXXXX along with their SHA-256 hex digests.
func GenerateRecoveryCodes(count int) ([]string, []string, error) {
	if count <= 0 {
		count = RecoveryCodeCount
	}
	plain := make([]string, 0, count)
	hashes := make([]string, 0, count)
	for range count {
		var raw [9]byte // 72 bits of CSPRNG entropy.
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, nil, err
		}
		encoded := base32NoPad.EncodeToString(raw[:]) // 15 Base32 characters.
		code := encoded[:5] + "-" + encoded[5:10] + "-" + encoded[10:15]
		plain = append(plain, code)
		hashes = append(hashes, HashRecoveryCode(code))
	}
	return plain, hashes, nil
}

// HashRecoveryCode normalizes a recovery code and returns its SHA-256 hex digest.
func HashRecoveryCode(code string) string {
	clean := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(code), "-", ""), " ", ""))
	sum := sha256.Sum256([]byte(clean))
	return hex.EncodeToString(sum[:])
}
