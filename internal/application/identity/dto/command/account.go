// Package command defines input commands for identity account and directory use cases.
package command

import idmodel "github.com/goairix/openvpn/internal/domain/identity/model"

// CreateAccountCommand creates a local VPN account and password credential.
type CreateAccountCommand struct {
	Username           string
	DisplayName        string
	Password           string
	MustChangePassword bool
}

// UpdateAccountCommand updates an account's enabled state and/or ordinary admin role.
type UpdateAccountCommand struct {
	Enabled *bool
	Admin   *bool
}

// ResetPasswordCommand replaces a local account's password with an optional forced change flag.
type ResetPasswordCommand struct {
	Password           string
	MustChangePassword bool
}

// SaveLDAPConfigCommand submits enterprise LDAP settings for validation and storage.
type SaveLDAPConfigCommand struct {
	Config idmodel.LDAPConfig
}
