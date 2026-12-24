// Package service implements pure domain services for account RBAC, password policy, and directory sync planning.
package service

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	iderr "github.com/goairix/openvpn/internal/domain/identity/errors"
	"github.com/goairix/openvpn/internal/domain/identity/model"
)

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,64}$`)

// AccessControlService enforces role boundaries and local super-administrator recovery guarantees.
type AccessControlService struct{}

// NewAccessControlService constructs an AccessControlService.
func NewAccessControlService() *AccessControlService {
	return &AccessControlService{}
}

// CanManageAccount prevents ordinary administrators from modifying or bypassing administrator accounts.
func (s *AccessControlService) CanManageAccount(actor, target model.User) error {
	if !actor.Can(model.ModuleAccounts) || (target.Admin && !actor.IsSuperAdmin()) {
		return iderr.ErrForbidden
	}
	return nil
}

// PreserveSuperAdmin ensures at least one enabled local super administrator with a password hash remains.
func (s *AccessControlService) PreserveSuperAdmin(
	target model.User,
	allUsers []model.User,
	passwordHashes map[string]string,
) error {
	if !target.IsSuperAdmin() || target.Source != "" {
		return nil
	}
	for _, other := range allUsers {
		if other.ID != target.ID && other.IsSuperAdmin() && other.Source == "" && passwordHashes[other.ID] != "" {
			return nil
		}
	}
	return iderr.ErrLastSuperAdmin
}

// ValidateModuleGrant validates and deduplicates module assignments for an ordinary administrator.
func (s *AccessControlService) ValidateModuleGrant(actor, target model.User, modules []model.Module) ([]model.Module, error) {
	if !actor.IsSuperAdmin() {
		return nil, iderr.ErrForbidden
	}
	if !target.Admin || target.SuperAdmin {
		return nil, iderr.ErrInvalidRoleChange.WithMessage("只能为普通管理员分配模块权限")
	}
	result := make([]model.Module, 0, len(modules))
	for _, module := range modules {
		if !module.Valid() {
			return nil, iderr.ErrInvalidModule
		}
		if !slices.Contains(result, module) {
			result = append(result, module)
		}
	}
	return result, nil
}

// PasswordPolicyService validates local usernames, display names, and password complexity/byte limits.
type PasswordPolicyService struct{}

// NewPasswordPolicyService constructs a PasswordPolicyService.
func NewPasswordPolicyService() *PasswordPolicyService {
	return &PasswordPolicyService{}
}

// BuildLocalAccount validates username/displayName and creates a normalized enabled local User.
func (s *PasswordPolicyService) BuildLocalAccount(username, displayName string) (model.User, error) {
	username, displayName = strings.TrimSpace(username), strings.TrimSpace(displayName)
	if !usernamePattern.MatchString(username) || displayName == "" || len(displayName) > 256 {
		return model.User{}, iderr.ErrInvalidAccount
	}
	return model.User{
		ID:          "local:" + strings.ToLower(username),
		Username:    username,
		DisplayName: displayName,
		Enabled:     true,
	}, nil
}

// ValidateLocalPassword enforces minimum length (8 runes) and bcrypt 72-byte ceiling.
func (s *PasswordPolicyService) ValidateLocalPassword(password string) error {
	if utf8.RuneCountInString(password) < 8 {
		return iderr.ErrInvalidPassword.WithMessage("本地密码至少需要 8 个字符")
	}
	if len(password) > 72 {
		return iderr.ErrInvalidPassword.WithMessage("本地密码最多支持 72 字节")
	}
	return nil
}
