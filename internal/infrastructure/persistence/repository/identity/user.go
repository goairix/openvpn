// Package identity implements persistence repositories for VPN accounts, passwords, and directory state.
package identity

import (
	"context"
	"errors"
	"maps"
	"slices"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idrepo "github.com/goairix/openvpn/internal/domain/identity/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// UserRepository implements domain/identity/repository.UserRepository over PolicyCommitter.
type UserRepository struct {
	committer *uow.PolicyCommitter
}

var _ idrepo.UserRepository = (*UserRepository)(nil)

// NewUserRepository creates a UserRepository backed by committer.
func NewUserRepository(committer *uow.PolicyCommitter) *UserRepository {
	return &UserRepository{committer: committer}
}

func (r *UserRepository) AccessVersion(ctx context.Context) (int, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return 0, err
	}
	return state.AccessVersion, nil
}

func (r *UserRepository) SetAccessVersion(ctx context.Context, version int) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("UserRepository.SetAccessVersion must be called inside WithinPolicyTx")
	}
	state.AccessVersion = version
	return nil
}

func (r *UserRepository) ListUsers(ctx context.Context) ([]idmodel.User, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	return fromDomainUsers(state.Users), nil
}

func (r *UserRepository) FindByID(ctx context.Context, id string) (idmodel.User, bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return idmodel.User{}, false, err
	}
	for _, u := range state.Users {
		if u.ID == id {
			return fromDomainUser(u), true, nil
		}
	}
	return idmodel.User{}, false, nil
}

func (r *UserRepository) PasswordHashes(ctx context.Context) (map[string]string, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(state.PasswordHashes))
	maps.Copy(out, state.PasswordHashes)
	return out, nil
}

func (r *UserRepository) PasswordHash(ctx context.Context, userID string) (string, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return "", err
	}
	return state.PasswordHashes[userID], nil
}

func (r *UserRepository) SetPasswordHash(ctx context.Context, userID, hash string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("UserRepository.SetPasswordHash must be called inside WithinPolicyTx")
	}
	if state.PasswordHashes == nil {
		state.PasswordHashes = make(map[string]string)
	}
	state.PasswordHashes[userID] = hash
	return nil
}

func (r *UserRepository) SaveUser(ctx context.Context, user idmodel.User) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("UserRepository.SaveUser must be called inside WithinPolicyTx")
	}
	converted := toDomainUser(user)
	if idx := slices.IndexFunc(state.Users, func(u domain.User) bool { return u.ID == user.ID }); idx >= 0 {
		state.Users[idx] = converted
		return nil
	}
	state.Users = append(state.Users, converted)
	return nil
}

func (r *UserRepository) SaveUsers(ctx context.Context, users []idmodel.User) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("UserRepository.SaveUsers must be called inside WithinPolicyTx")
	}
	state.Users = toDomainUsers(users)
	return nil
}

func (r *UserRepository) RemoveDeletedLocalUser(ctx context.Context, userID string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("UserRepository.RemoveDeletedLocalUser must be called inside WithinPolicyTx")
	}
	state.Users = slices.DeleteFunc(state.Users, func(u domain.User) bool { return u.ID == userID && u.Deleted })
	return nil
}

func (r *UserRepository) HasUnrevokedDevices(ctx context.Context, userID string) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(state.Devices, func(d domain.Device) bool {
		return d.UserID == userID && !d.Revoked
	}), nil
}

func (r *UserRepository) DisableUserDevices(ctx context.Context, userID string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("UserRepository.DisableUserDevices must be called inside WithinPolicyTx")
	}
	for i := range state.Devices {
		if state.Devices[i].UserID == userID && !state.Devices[i].Revoked {
			state.Devices[i].Enabled, state.Devices[i].Pending = false, false
		}
	}
	return nil
}

func (r *UserRepository) ListPendingRevocationDeviceIDs(ctx context.Context, userID string) ([]string, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, d := range state.Devices {
		if d.UserID == userID && !d.Enabled && !d.Revoked {
			ids = append(ids, d.ID)
		}
	}
	return ids, nil
}

func (r *UserRepository) ListUnrevokedDeviceIDs(ctx context.Context, userID string) ([]string, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, d := range state.Devices {
		if d.UserID == userID && !d.Revoked {
			ids = append(ids, d.ID)
		}
	}
	return ids, nil
}

func (r *UserRepository) DeleteUserArtifacts(ctx context.Context, userID string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("UserRepository.DeleteUserArtifacts must be called inside WithinPolicyTx")
	}
	delete(state.PasswordHashes, userID)
	delete(state.Memberships, userID)
	state.Grants = slices.DeleteFunc(state.Grants, func(g domain.Grant) bool {
		return g.Kind == domain.UserSubject && g.SubjectID == userID
	})
	for i := range state.Devices {
		if state.Devices[i].UserID == userID {
			state.Devices[i].Enabled, state.Devices[i].Pending = false, false
		}
	}
	return nil
}

func (r *UserRepository) Membership(ctx context.Context, userID string) (idmodel.Membership, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return idmodel.Membership{}, err
	}
	m := state.Memberships[userID]
	return idmodel.Membership{
		Departments: slices.Clone(m.Departments),
		Groups:      slices.Clone(m.Groups),
	}, nil
}

func fromDomainUser(u domain.User) idmodel.User {
	var modules []idmodel.Module
	if len(u.Modules) > 0 {
		modules = make([]idmodel.Module, len(u.Modules))
		for i, m := range u.Modules {
			modules[i] = idmodel.Module(m)
		}
	}
	return idmodel.User{
		ID:                 u.ID,
		Username:           u.Username,
		DisplayName:        u.DisplayName,
		Admin:              u.Admin,
		SuperAdmin:         u.SuperAdmin,
		Modules:            modules,
		Source:             u.Source,
		ExternalID:         u.ExternalID,
		Enabled:            u.Enabled,
		SourceDisabled:     u.SourceDisabled,
		NeedsReview:        u.NeedsReview,
		Deleted:            u.Deleted,
		MustChangePassword: u.MustChangePassword,
	}
}

func toDomainUser(u idmodel.User) domain.User {
	var modules []domain.Module
	if len(u.Modules) > 0 {
		modules = make([]domain.Module, len(u.Modules))
		for i, m := range u.Modules {
			modules[i] = domain.Module(m)
		}
	}
	return domain.User{
		ID:                 u.ID,
		Username:           u.Username,
		DisplayName:        u.DisplayName,
		Admin:              u.Admin,
		SuperAdmin:         u.SuperAdmin,
		Modules:            modules,
		Source:             u.Source,
		ExternalID:         u.ExternalID,
		Enabled:            u.Enabled,
		SourceDisabled:     u.SourceDisabled,
		NeedsReview:        u.NeedsReview,
		Deleted:            u.Deleted,
		MustChangePassword: u.MustChangePassword,
	}
}

func fromDomainUsers(users []domain.User) []idmodel.User {
	out := make([]idmodel.User, len(users))
	for i, u := range users {
		out[i] = fromDomainUser(u)
	}
	return out
}

func toDomainUsers(users []idmodel.User) []domain.User {
	out := make([]domain.User, len(users))
	for i, u := range users {
		out[i] = toDomainUser(u)
	}
	return out
}
