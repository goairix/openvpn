package application

import (
	"context"
	"fmt"
	"slices"

	"openvpn-management/internal/domain"
)

// SetUserResources atomically replaces direct grants while preserving inherited grants.
func (s *Service) SetUserResources(ctx context.Context, actor, id string, resources []string) error {
	return s.Update(ctx, actor, "user.resources "+id, func(state *domain.State) error {
		if !slices.ContainsFunc(state.Users, func(u domain.User) bool { return u.ID == id && !u.Deleted }) {
			return fmt.Errorf("账号不存在")
		}
		for _, resource := range resources {
			if _, ok := state.Resources[resource]; !ok {
				return fmt.Errorf("资源不存在")
			}
		}
		state.Grants = slices.DeleteFunc(state.Grants, func(g domain.Grant) bool { return g.Kind == domain.UserSubject && g.SubjectID == id })
		for _, resource := range resources {
			grant := domain.Grant{Kind: domain.UserSubject, SubjectID: id, ResourceID: resource}
			if !slices.Contains(state.Grants, grant) {
				state.Grants = append(state.Grants, grant)
			}
		}
		return nil
	})
}

// DeleteUser disables login and all credentials before the gateway revocation is attempted.
// Keeping the tombstone makes interrupted deletion retryable and excludes LDAP reimports.
func (s *Service) DeleteUser(ctx context.Context, actor, id string) error {
	return s.Update(ctx, actor, "user.delete "+id, func(state *domain.State) error {
		index := slices.IndexFunc(state.Users, func(u domain.User) bool { return u.ID == id })
		if index < 0 {
			return fmt.Errorf("账号不存在")
		}
		user := &state.Users[index]
		if user.Admin && user.Enabled && user.Source == "" &&
			!slices.ContainsFunc(state.Users, func(other domain.User) bool {
				return other.ID != id && !other.Deleted && other.Admin && other.Enabled && other.Source == "" && state.PasswordHashes[other.ID] != ""
			}) {
			return fmt.Errorf("至少保留一个已启用的本地管理员")
		}
		user.Deleted, user.Enabled, user.Admin = true, false, false
		delete(state.PasswordHashes, id)
		delete(state.Memberships, id)
		state.Grants = slices.DeleteFunc(state.Grants, func(g domain.Grant) bool { return g.Kind == domain.UserSubject && g.SubjectID == id })
		for i := range state.Devices {
			if state.Devices[i].UserID == id {
				state.Devices[i].Enabled, state.Devices[i].Pending = false, false
			}
		}
		return nil
	})
}
