package model

import "time"

// WebAuthnCredential represents one registered Passkey or FIDO2 hardware security key bound to a user.
type WebAuthnCredential struct {
	ID            string     `json:"ID"`
	UserID        string     `json:"UserID"`
	Name          string     `json:"Name"`
	CredentialID  string     `json:"CredentialID"`
	PublicKeyCOSE string     `json:"-"`
	Algorithm     int        `json:"Algorithm"`
	SignCount     uint32     `json:"SignCount"`
	Transports    []string   `json:"Transports,omitempty"`
	CreatedAt     time.Time  `json:"CreatedAt"`
	LastUsedAt    *time.Time `json:"LastUsedAt,omitempty"`
}

// VerifiedPasskeyRegistration is the cryptographic result of verifying a WebAuthn create ceremony.
type VerifiedPasskeyRegistration struct {
	CredentialID  string
	PublicKeyCOSE string
	Algorithm     int
	SignCount     uint32
}
