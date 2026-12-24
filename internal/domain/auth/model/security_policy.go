package model

// SecurityPolicy governs platform-wide authentication hardening rules.
type SecurityPolicy struct {
	// RequireAdminMFA enforces TOTP 2FA enrollment for all administrator accounts.
	RequireAdminMFA bool `json:",omitempty"`
}

const (
	// DefaultMaxDevicesPerProtocol is the per-user per-protocol device cap when unset.
	DefaultMaxDevicesPerProtocol = 3
	// MaxAllowedDevicesPerProtocol bounds administrator configuration of MaxDevicesPerProtocol.
	MaxAllowedDevicesPerProtocol = 10
)

// EffectiveMaxDevicesPerProtocol returns the active per-user per-protocol device limit.
func EffectiveMaxDevicesPerProtocol(configured int) int {
	if configured <= 0 {
		return DefaultMaxDevicesPerProtocol
	}
	return configured
}
