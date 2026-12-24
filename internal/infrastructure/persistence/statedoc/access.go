package statedoc

import (
	"errors"
	"slices"

	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

// Module identifies a management capability; a grant includes reading and operating it.
type Module string

const (
	// ModuleWireGuard permits independent WireGuard instance management.
	ModuleWireGuard Module = "wireguard"
	// ModuleSites permits managing remote network gateways and their credentials.
	ModuleSites Module = "sites"
	// ModuleSessions permits viewing live VPN connections.
	ModuleSessions Module = "sessions"
	// ModuleAccounts permits managing ordinary user accounts.
	ModuleAccounts Module = "accounts"
	// ModuleResources permits resource definitions and VPN access grants.
	ModuleResources Module = "resources"
	// ModuleVPN permits instance configuration and publication.
	ModuleVPN Module = "vpn"
	// ModuleDirectory permits identity source configuration and synchronization.
	ModuleDirectory Module = "directory"
	// ModuleAudit permits reading administrative events.
	ModuleAudit Module = "audit"
)

var ErrForbidden error = sharederr.ErrForbidden

func (m Module) Valid() bool {
	switch m {
	case ModuleWireGuard, ModuleSites, ModuleSessions, ModuleAccounts, ModuleResources, ModuleVPN, ModuleDirectory, ModuleAudit:
		return true
	}
	return false
}
func (u User) IsSuperAdmin() bool {
	return u.Admin && u.SuperAdmin && u.Enabled && !u.Deleted && !u.SourceDisabled
}
func (u User) Can(module Module) bool {
	return module.Valid() && u.Admin && u.Enabled && !u.Deleted && !u.SourceDisabled && (u.SuperAdmin || slices.Contains(u.Modules, module))
}
func (s State) User(id string) User {
	for _, u := range s.Users {
		if u.ID == id {
			return u
		}
	}
	return User{}
}

// CanManageAccount prevents password resets and account lifecycle actions from bypassing role control.
func (s State) CanManageAccount(actor string, target User) error {
	user := s.User(actor)
	if !user.Can(ModuleAccounts) || (target.Admin && !user.IsSuperAdmin()) {
		return ErrForbidden
	}
	return nil
}

// PreserveSuperAdmin keeps a locally authenticated recovery administrator available.
func (s State) PreserveSuperAdmin(target User) error {
	if !target.IsSuperAdmin() || target.Source != "" {
		return nil
	}
	for _, other := range s.Users {
		if other.ID != target.ID && other.IsSuperAdmin() && other.Source == "" && s.PasswordHashes[other.ID] != "" {
			return nil
		}
	}
	return errors.New("至少保留一个已启用的本地超级管理员")
}
