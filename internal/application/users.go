package application

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/goairix/openvpn/internal/domain"
)

// SetUserResources atomically replaces direct grants while preserving inherited grants.
func (s *Service) SetUserResources(ctx context.Context, actor, id string, resources []string) error {
	// Preserve the requested direct grants; inherited grants are deliberately unchanged.
	resourceIDs, err := json.Marshal(resources)
	if err != nil {
		return err
	}
	return s.Update(ctx, actor, "user.resources "+id+" resources="+string(resourceIDs), func(state *domain.State) error {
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
		if err := state.CanManageAccount(actor, *user); err != nil {
			return err
		}
		if err := state.PreserveSuperAdmin(*user); err != nil {
			return err
		}

		user.Deleted, user.Enabled, user.Admin, user.SuperAdmin = true, false, false, false
		user.Modules = nil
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
