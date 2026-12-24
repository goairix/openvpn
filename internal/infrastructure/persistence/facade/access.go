package facade

import (
	"context"
	"errors"
	"fmt"
	"slices"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// SetAdminModules replaces explicit grants. Only super administrators may grant authority.
func (s *Service) SetAdminModules(ctx context.Context, actor, id string, modules []domain.Module) error {
	return s.Update(ctx, actor, fmt.Sprintf("user.modules %s %v", id, modules), func(state *domain.State) error {
		if !state.User(actor).IsSuperAdmin() {
			return domain.ErrForbidden
		}
		index := slices.IndexFunc(state.Users, func(u domain.User) bool { return u.ID == id && !u.Deleted })
		if index < 0 {
			return errors.New("账号不存在")
		}
		target := &state.Users[index]
		if !target.Admin || target.SuperAdmin {
			return errors.New("只能为普通管理员分配模块权限")
		}
		result := make([]domain.Module, 0, len(modules))
		for _, module := range modules {
			if !module.Valid() {
				return errors.New("未知的管理模块")
			}
			if !slices.Contains(result, module) {
				result = append(result, module)
			}
		}
		target.Modules = result
		return nil
	})
}

// UpdateAccount applies status and role changes together, protecting higher-privilege identities.
func (s *Service) UpdateAccount(ctx context.Context, actor, id string, enabled, admin *bool) error {
	action := "user.update " + id
	if enabled != nil {
		action += fmt.Sprintf(" enabled=%t", *enabled)
	}
	if admin != nil {
		action += fmt.Sprintf(" admin=%t", *admin)
	}
	return s.Update(ctx, actor, action, func(state *domain.State) error {
		index := slices.IndexFunc(state.Users, func(u domain.User) bool { return u.ID == id && !u.Deleted })
		if index < 0 {
			return errors.New("账号不存在")
		}
		target := &state.Users[index]
		if err := state.CanManageAccount(actor, *target); err != nil {
			return err
		}
		if admin != nil {
			if !state.User(actor).IsSuperAdmin() {
				return domain.ErrForbidden
			}
			if target.SuperAdmin {
				return errors.New("不能通过普通管理员升降级修改超级管理员")
			}
		}
		if enabled != nil && *enabled && target.SourceDisabled {
			return errors.New("目录账号已停用")
		}
		if enabled != nil && !*enabled {
			if err := state.PreserveSuperAdmin(*target); err != nil {
				return err
			}
		}
		if admin != nil {
			if target.Admin != *admin {
				target.Modules = nil
			}
			target.Admin = *admin
		}
		if enabled != nil {
			target.Enabled = *enabled
		}
		if !target.Enabled {
			for i := range state.Devices {
				if state.Devices[i].UserID == id && !state.Devices[i].Revoked {
					state.Devices[i].Enabled, state.Devices[i].Pending = false, false
				}
			}
		}
		return nil
	})
}
