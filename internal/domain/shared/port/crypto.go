package port

// SecretCipher seals and opens sensitive configuration secrets at rest (e.g. LDAP bind password,
// OIDC client secret, MFA TOTP secret, webhook signing secret).
type SecretCipher interface {
	// Configured reports whether an encryption master key is active.
	Configured() bool
	// Encrypt seals plaintext into an authenticated ciphertext envelope.
	Encrypt(plaintext string) (string, error)
	// Decrypt opens a sealed envelope, returning legacy plaintext values unchanged when unencrypted.
	Decrypt(value string) (string, error)
	// IsEncrypted reports whether value carries the authenticated ciphertext envelope prefix.
	IsEncrypted(value string) bool
}
