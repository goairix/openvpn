package model

import "time"

// StepUpGrant records a time-bounded data-plane re-authentication pass for one VPN user.
type StepUpGrant struct {
	ID             string
	UserID         string
	GatewayID      string
	VerifiedMethod string // "totp" or "password"
	ClientIP       string
	VerifiedAt     time.Time
	ExpiresAt      time.Time
	RevokedAt      *time.Time
	RevokedBy      string
}

// StepUpStatus summarizes a user's current Step-Up requirement and active pass for the portal UI.
type StepUpStatus struct {
	Required               bool
	GlobalRequired         bool
	ProtectedResourceCount int
	Active                 bool
	ExpiresAt              *time.Time `json:",omitempty"`
	MFAEnabled             bool
	RequireMFA             bool
	TTLHours               int
}
