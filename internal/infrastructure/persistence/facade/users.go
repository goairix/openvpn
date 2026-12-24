package facade

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// SetUserResources atomically replaces direct grants while preserving inherited grants
// and existing non-expired TTLs on retained direct grants.
func (s *Service) SetUserResources(ctx context.Context, actor, id string, resources []string) error {
	// Preserve the requested direct grants; inherited grants are deliberately unchanged.
	resourceIDs, err := json.Marshal(resources)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	return s.Update(ctx, actor, "user.resources "+id+" resources="+string(resourceIDs), func(state *domain.State) error {
		if !slices.ContainsFunc(state.Users, func(u domain.User) bool { return u.ID == id && !u.Deleted }) {
			return fmt.Errorf("账号不存在")
		}
		for _, resource := range resources {
			if _, ok := state.Resources[resource]; !ok {
				return fmt.Errorf("资源不存在")
			}
		}
		existingExpiry := make(map[string]*time.Time)
		for _, g := range state.Grants {
			if g.Kind == domain.UserSubject && g.SubjectID == id && !g.IsExpired(now) && g.ExpiresAt != nil {
				t := g.ExpiresAt.UTC()
				existingExpiry[g.ResourceID] = &t
			}
		}
		state.Grants = slices.DeleteFunc(state.Grants, func(g domain.Grant) bool { return g.Kind == domain.UserSubject && g.SubjectID == id })
		for _, resource := range resources {
			grant := domain.Grant{Kind: domain.UserSubject, SubjectID: id, ResourceID: resource, ExpiresAt: existingExpiry[resource]}
			if !slices.ContainsFunc(state.Grants, func(existing domain.Grant) bool { return existing.SameKey(grant) }) {
				state.Grants = append(state.Grants, grant)
			}
		}
		return nil
	})
}

// ExpireGrants atomically removes all grants whose ExpiresAt <= now in a single transaction.
// It returns 0 without mutating state or bumping policy versions when no grants have expired.
func (s *Service) ExpireGrants(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	current, err := s.State(ctx)
	if err != nil {
		return 0, err
	}
	expiredCount := 0
	for _, g := range current.Grants {
		if g.IsExpired(now) {
			expiredCount++
		}
	}
	if expiredCount == 0 {
		return 0, nil
	}
	var errNothingExpired = fmt.Errorf("nothing expired")
	removed := 0
	err = s.Update(ctx, "system", fmt.Sprintf("grant.expire count=%d", expiredCount), func(state *domain.State) error {
		kept := state.Grants[:0]
		for _, g := range state.Grants {
			if g.IsExpired(now) {
				removed++
				continue
			}
			kept = append(kept, g)
		}
		if removed == 0 {
			return errNothingExpired
		}
		state.Grants = kept
		return nil
	})
	if err == errNothingExpired {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return removed, nil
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
