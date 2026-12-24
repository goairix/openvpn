// Package application coordinates management transactions independently of the database.
package facade

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/goairix/openvpn/internal/infrastructure/persistence/policy"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// Service exposes management use cases over a repository.
type Service struct{ repo domain.Repository }

// New wires the application to a persistence adapter.
func New(repo domain.Repository) *Service { return &Service{repo: repo} }

// SessionStore exposes the repository's durable session backend when supported.
func (s *Service) SessionStore() domain.SessionStore {
	ss, _ := s.repo.(domain.SessionStore)
	return ss
}

// MFAStore exposes the repository's durable MFA backend when supported.
func (s *Service) MFAStore() domain.MFAStore {
	ms, _ := s.repo.(domain.MFAStore)
	return ms
}

// SessionHistoryStore exposes the repository's durable session history backend when supported.
func (s *Service) SessionHistoryStore() domain.SessionHistoryStore {
	hs, _ := s.repo.(domain.SessionHistoryStore)
	return hs
}

func (s *Service) State(ctx context.Context) (domain.State, error)     { return s.repo.State(ctx) }
func (s *Service) Latest(ctx context.Context) (domain.Snapshot, error) { return s.repo.Latest(ctx) }
func (s *Service) Policy(ctx context.Context, version uint64) (domain.Snapshot, error) {
	return s.repo.Policy(ctx, version)
}
func (s *Service) Audit(ctx context.Context) ([]domain.Event, error) { return s.repo.Audit(ctx) }
func (s *Service) AuditPage(ctx context.Context, page, pageSize int) ([]domain.Event, int, error) {
	if pager, ok := s.repo.(interface {
		AuditPage(context.Context, int, int) ([]domain.Event, int, error)
	}); ok {
		return pager.AuditPage(ctx, page, pageSize)
	}
	events, err := s.repo.Audit(ctx)
	if err != nil {
		return nil, 0, err
	}
	total := len(events)
	if total == 0 || page < 1 || pageSize < 1 || page-1 > (total-1)/pageSize {
		return []domain.Event{}, total, nil
	}
	start := (page - 1) * pageSize
	end := min(start+pageSize, total)
	out := make([]domain.Event, 0, end-start)
	for i := total - 1 - start; i >= total-end; i-- {
		out = append(out, events[i])
	}
	return out, total, nil
}
func (s *Service) AuditRecent(ctx context.Context, limit int) ([]domain.Event, error) {
	if recent, ok := s.repo.(interface {
		AuditRecent(context.Context, int) ([]domain.Event, error)
	}); ok {
		return recent.AuditRecent(ctx, limit)
	}
	events, err := s.repo.Audit(ctx)
	if err != nil || limit <= 0 || len(events) <= limit {
		return events, err
	}
	return events[len(events)-limit:], nil
}
func (s *Service) AuditQuery(ctx context.Context, filter domain.AuditFilter) ([]domain.Event, int, error) {
	if querier, ok := s.repo.(interface {
		AuditQuery(context.Context, domain.AuditFilter) ([]domain.Event, int, error)
	}); ok {
		return querier.AuditQuery(ctx, filter)
	}
	events, err := s.repo.Audit(ctx)
	if err != nil {
		return nil, 0, err
	}
	out := make([]domain.Event, 0, len(events))
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		if filter.Actor != "" && ev.Actor != filter.Actor {
			continue
		}
		if filter.ActionPrefix != "" && !strings.HasPrefix(strings.ToLower(ev.Action), strings.ToLower(filter.ActionPrefix)) {
			continue
		}
		out = append(out, ev)
	}
	total := len(out)
	if filter.Offset >= total {
		return []domain.Event{}, total, nil
	}
	out = out[max(filter.Offset, 0):]
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, total, nil
}
func (s *Service) PrunePolicies(ctx context.Context, keepRecent int, keepVersion uint64) (int64, error) {
	if pruner, ok := s.repo.(interface {
		PrunePolicies(context.Context, int, uint64) (int64, error)
	}); ok {
		return pruner.PrunePolicies(ctx, keepRecent, keepVersion)
	}
	return 0, nil
}
func (s *Service) Record(ctx context.Context, actor, action string) error {
	return s.repo.Record(ctx, actor, action)
}

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,64}$`)

// Update applies a business mutation and generates the corresponding desired policy.
func (s *Service) Update(ctx context.Context, actor, action string, mutate func(*domain.State) error) error {
	return s.repo.Commit(ctx, actor, action, func(state *domain.State, version uint64) (domain.Snapshot, error) {
		if err := mutate(state); err != nil {
			return domain.Snapshot{}, err
		}
		if err := state.ValidateVPNs(); err != nil {
			return domain.Snapshot{}, err
		}
		users := make([]policy.User, 0, len(state.Users))
		for _, user := range state.Users {
			membership := state.Memberships[user.ID]
			users = append(users, policy.User{ID: user.ID, Enabled: user.Enabled && !user.Deleted && !user.SourceDisabled, Departments: membership.Departments, Groups: membership.Groups})
		}
		snapshot, err := policy.BuildSnapshot(version, policy.State{
			WireGuard: state.WireGuard, Users: users, Devices: state.Devices, DepartmentParents: state.DepartmentParents,
			Resources: state.Resources, ResourcePorts: state.ResourcePorts, ResourceGroups: state.ResourceGroups,
			ResourceMetadata: state.ResourceMetadata, Grants: state.Grants, Sites: state.Sites, ResourceSites: state.ResourceSites,
		})
		snapshot.NAT = state.Instance != nil && state.Instance.Forwarding == "nat"
		return snapshot, err

	})
}

// CreateLocalUser saves an enabled local identity.
func (s *Service) CreateLocalUser(ctx context.Context, username, displayName string) (domain.User, error) {
	username, displayName = strings.TrimSpace(username), strings.TrimSpace(displayName)
	if !usernamePattern.MatchString(username) || displayName == "" || len(displayName) > 256 {
		return domain.User{}, fmt.Errorf("invalid username or display name")
	}
	user := domain.User{ID: "local:" + strings.ToLower(username), Username: username, DisplayName: displayName, Enabled: true}
	err := s.Update(ctx, "admin", "local-user.create "+user.ID, func(state *domain.State) error {
		for _, existing := range state.Users {
			if existing.ID == user.ID {
				return fmt.Errorf("local username already exists")
			}
		}
		state.Users = append(state.Users, user)
		return nil
	})
	if err != nil {
		return domain.User{}, err
	}
	return user, nil
}
