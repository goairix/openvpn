package model

// SecurityPolicy governs platform-wide authentication hardening rules.
type SecurityPolicy struct {
	// RequireAdminMFA enforces TOTP 2FA enrollment for all administrator accounts.
	RequireAdminMFA bool `json:",omitempty"`
	// DataPlaneReAuthHours enforces periodic data-plane Step-Up re-authentication across all resources (0=off, 1..168).
	DataPlaneReAuthHours int `json:",omitempty"`
	// StepUpTTLHours configures how long one Step-Up verification remains valid for RequireStepUp resources (0=default 8h, 1..72).
	StepUpTTLHours int `json:",omitempty"`
	// StepUpRequireMFA requires TOTP enrollment before activating data-plane Step-Up (blocks local-password fallback).
	StepUpRequireMFA bool `json:",omitempty"`
}

const (
	// DefaultMaxDevicesPerProtocol is the per-user per-protocol device cap when unset.
	DefaultMaxDevicesPerProtocol = 3
	// MaxAllowedDevicesPerProtocol bounds administrator configuration of MaxDevicesPerProtocol.
	MaxAllowedDevicesPerProtocol = 10
	// DefaultStepUpTTLHours is the default Step-Up validity window in hours when unset.
	DefaultStepUpTTLHours = 8
	// MaxStepUpTTLHours bounds per-activation Step-Up validity (72 hours).
	MaxStepUpTTLHours = 72
	// MaxDataPlaneReAuthHours bounds global data-plane re-authentication interval (7 days).
	MaxDataPlaneReAuthHours = 168
)

// EffectiveStepUpTTLHours computes the active Step-Up grant lifetime in hours.
func (p SecurityPolicy) EffectiveStepUpTTLHours() int {
	ttl := p.StepUpTTLHours
	if ttl <= 0 {
		ttl = DefaultStepUpTTLHours
	}
	if p.DataPlaneReAuthHours > 0 && (p.StepUpTTLHours <= 0 || p.DataPlaneReAuthHours < ttl) {
		ttl = p.DataPlaneReAuthHours
	}
	return ttl
}

// EffectiveMaxDevicesPerProtocol returns the active per-user per-protocol device limit.
func EffectiveMaxDevicesPerProtocol(configured int) int {
	if configured <= 0 {
		return DefaultMaxDevicesPerProtocol
	}
	return configured
}
