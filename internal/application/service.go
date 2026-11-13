// Package application coordinates management transactions independently of the database.
package application

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"openvpn-management/internal/domain"
	"openvpn-management/internal/gateway"
	"openvpn-management/internal/policy"
)

// Repository persists a state change, its policy snapshot and audit event atomically.
type Repository interface {
	State(context.Context) (domain.State, error)
	Latest(context.Context) (gateway.Snapshot, error)
	Policy(context.Context, uint64) (gateway.Snapshot, error)
	Audit(context.Context) ([]domain.Event, error)
	Record(context.Context, string, string) error
	Commit(context.Context, string, string, func(*domain.State, uint64) (gateway.Snapshot, error)) error
}

// Service exposes management use cases over a repository.
type Service struct{ repo Repository }

// New wires the application to a persistence adapter.
func New(repo Repository) *Service { return &Service{repo: repo} }

func (s *Service) State(ctx context.Context) (domain.State, error)      { return s.repo.State(ctx) }
func (s *Service) Latest(ctx context.Context) (gateway.Snapshot, error) { return s.repo.Latest(ctx) }
func (s *Service) Policy(ctx context.Context, version uint64) (gateway.Snapshot, error) {
	return s.repo.Policy(ctx, version)
}
func (s *Service) Audit(ctx context.Context) ([]domain.Event, error) { return s.repo.Audit(ctx) }
func (s *Service) Record(ctx context.Context, actor, action string) error {
	return s.repo.Record(ctx, actor, action)
}

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,64}$`)

// Update applies a business mutation and generates the corresponding desired policy.
func (s *Service) Update(ctx context.Context, actor, action string, mutate func(*domain.State) error) error {
	return s.repo.Commit(ctx, actor, action, func(state *domain.State, version uint64) (gateway.Snapshot, error) {
		if err := mutate(state); err != nil {
			return gateway.Snapshot{}, err
		}
		users := make([]policy.User, 0, len(state.Users))
		for _, user := range state.Users {
			membership := state.Memberships[user.ID]
			users = append(users, policy.User{ID: user.ID, Enabled: user.Enabled, Departments: membership.Departments, Groups: membership.Groups})
		}
		return policy.BuildSnapshot(version, policy.State{
			Users: users, Devices: state.Devices, DepartmentParents: state.DepartmentParents,
			Resources: state.Resources, Grants: state.Grants,
		})

	})
}

// CreateLocalUser saves an enabled local account with no initial eligibility.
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
