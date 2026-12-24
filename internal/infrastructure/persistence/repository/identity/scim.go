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

// SCIMRepository implements domain/identity/repository.SCIMRepository over PolicyCommitter.
type SCIMRepository struct {
	committer *uow.PolicyCommitter
}

var _ idrepo.SCIMRepository = (*SCIMRepository)(nil)

// NewSCIMRepository constructs a SCIMRepository.
func NewSCIMRepository(committer *uow.PolicyCommitter) *SCIMRepository {
	return &SCIMRepository{committer: committer}
}

func (r *SCIMRepository) ReadSCIMConfig(ctx context.Context) (idmodel.SCIMConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return idmodel.SCIMConfig{}, err
	}
	if state.SCIM == nil {
		return idmodel.SCIMConfig{SourceID: "scim"}, nil
	}
	return idmodel.SCIMConfig{
		Enabled:     state.SCIM.Enabled,
		SourceID:    state.SCIM.SourceID,
		TokenPrefix: state.SCIM.TokenPrefix,
		TokenHash:   state.SCIM.TokenHash,
	}, nil
}

func (r *SCIMRepository) SaveSCIMConfig(ctx context.Context, cfg idmodel.SCIMConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("SCIMRepository.SaveSCIMConfig must be called inside WithinPolicyTx")
	}
	state.SCIM = &domain.SCIMConfig{
		Enabled:     cfg.Enabled,
		SourceID:    cfg.EffectiveSourceID(),
		TokenPrefix: cfg.TokenPrefix,
		TokenHash:   cfg.TokenHash,
	}
	return nil
}

func (r *SCIMRepository) ReadDirectoryState(ctx context.Context) (idmodel.DirectoryState, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return idmodel.DirectoryState{}, err
	}
	deptParents := make(map[string]string, len(state.DepartmentParents))
	maps.Copy(deptParents, state.DepartmentParents)
	deptNames := make(map[string]string, len(state.DepartmentNames))
	maps.Copy(deptNames, state.DepartmentNames)
	groups := make(map[string]string, len(state.Groups))
	maps.Copy(groups, state.Groups)
	memberships := make(map[string]idmodel.Membership, len(state.Memberships))
	for id, m := range state.Memberships {
		memberships[id] = idmodel.Membership{
			Departments: slices.Clone(m.Departments),
			Groups:      slices.Clone(m.Groups),
		}
	}
	return idmodel.DirectoryState{
		Users:             fromDomainUsers(state.Users),
		DepartmentParents: deptParents,
		DepartmentNames:   deptNames,
		Groups:            groups,
		Memberships:       memberships,
	}, nil
}

func (r *SCIMRepository) ApplySCIMState(ctx context.Context, next idmodel.DirectoryState, disabledUserIDs []string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("SCIMRepository.ApplySCIMState must be called inside WithinPolicyTx")
	}
	state.Users = toDomainUsers(next.Users)
	state.Groups = next.Groups
	memberships := make(map[string]domain.Membership, len(next.Memberships))
	for id, m := range next.Memberships {
		memberships[id] = domain.Membership{
			Departments: m.Departments,
			Groups:      m.Groups,
		}
	}
	state.Memberships = memberships
	if len(disabledUserIDs) > 0 {
		disabled := make(map[string]bool, len(disabledUserIDs))
		for _, id := range disabledUserIDs {
			disabled[id] = true
		}
		for i := range state.Devices {
			if state.Devices[i].SiteID == "" && disabled[state.Devices[i].UserID] {
				state.Devices[i].Enabled = false
				state.Devices[i].Pending = false
			}
		}
	}
	return nil
}

func (r *SCIMRepository) ListActiveDeviceIDsForUsers(ctx context.Context, userIDs []string) ([]string, error) {
	if len(userIDs) == 0 {
		return nil, nil
	}
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	targets := make(map[string]bool, len(userIDs))
	for _, id := range userIDs {
		targets[id] = true
	}
	var devIDs []string
	for _, d := range state.Devices {
		if d.SiteID == "" && targets[d.UserID] && !d.Revoked && !d.Pending {
			devIDs = append(devIDs, d.ID)
		}
	}
	return devIDs, nil
}
