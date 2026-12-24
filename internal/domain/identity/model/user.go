// Package model contains domain aggregates and value objects for VPN users, RBAC modules, and directory state.
package model

import "slices"

// Module identifies a management capability; a grant covers reading and operating that module.
type Module string

const (
	ModuleWireGuard Module = "wireguard"
	ModuleSites     Module = "sites"
	ModuleSessions  Module = "sessions"
	ModuleAccounts  Module = "accounts"
	ModuleResources Module = "resources"
	ModuleVPN       Module = "vpn"
	ModuleDirectory Module = "directory"
	ModuleAudit     Module = "audit"
)

// Valid reports whether m is a supported management module.
func (m Module) Valid() bool {
	switch m {
	case ModuleWireGuard, ModuleSites, ModuleSessions, ModuleAccounts,
		ModuleResources, ModuleVPN, ModuleDirectory, ModuleAudit:
		return true
	}
	return false
}

// User is a VPN account with a stable internal ID independent of usernames and directory identifiers.
type User struct {
	ID                 string
	Username           string
	DisplayName        string
	Admin              bool
	SuperAdmin         bool
	Modules            []Module
	Source             string
	ExternalID         string
	Enabled            bool
	SourceDisabled     bool
	NeedsReview        bool
	Deleted            bool
	MustChangePassword bool `json:",omitempty"`
}

// IsSuperAdmin reports whether u is an active super administrator.
func (u User) IsSuperAdmin() bool {
	return u.Admin && u.SuperAdmin && u.Enabled && !u.Deleted && !u.SourceDisabled
}

// Can reports whether u currently holds authority over module.
func (u User) Can(module Module) bool {
	return module.Valid() && u.Admin && u.Enabled && !u.Deleted && !u.SourceDisabled &&
		(u.SuperAdmin || slices.Contains(u.Modules, module))
}

// Membership holds internal IDs for one user's directory department and group memberships.
type Membership struct {
	Departments []string
	Groups      []string
}
