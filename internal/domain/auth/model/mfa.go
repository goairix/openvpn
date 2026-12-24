package model

import "time"

// MFARecord stores one user's TOTP enrollment, recovery hashes, and atomic step replay state.
type MFARecord struct {
	UserID           string
	Enabled          bool
	EncryptedSecret  string
	PendingSecret    string
	PendingExpiresAt time.Time
	RecoveryHashes   []string
	LastUsedStep     int64
	UpdatedAt        time.Time
}

// MFAChallenge is a short-lived single-use login challenge awaiting TOTP or recovery verification.
type MFAChallenge struct {
	TokenHash string
	UserID    string
	Realm     SessionRealm
	ClientIP  string
	Attempts  int
	ExpiresAt time.Time
	CreatedAt time.Time
}
