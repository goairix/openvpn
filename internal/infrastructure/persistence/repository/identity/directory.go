package identity

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idrepo "github.com/goairix/openvpn/internal/domain/identity/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/directory"
)

// DirectoryRepository implements domain/identity/repository.DirectoryRepository over PolicyCommitter.
type DirectoryRepository struct {
	committer   *uow.PolicyCommitter
	defaultLDAP directory.LDAP
}

var _ idrepo.DirectoryRepository = (*DirectoryRepository)(nil)

// NewDirectoryRepository creates a DirectoryRepository backed by committer and fallback startup LDAP config.
func NewDirectoryRepository(committer *uow.PolicyCommitter, defaultLDAP directory.LDAP) *DirectoryRepository {
	return &DirectoryRepository{
		committer:   committer,
		defaultLDAP: defaultLDAP,
	}
}

func (r *DirectoryRepository) ReadLDAPConfigRaw(ctx context.Context) (idmodel.LDAPConfig, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return idmodel.LDAPConfig{}, err
	}
	cfg := r.defaultLDAP
	if len(state.LDAPConfiguration) > 0 {
		cfg = directory.LDAP{}
		if err := json.Unmarshal(state.LDAPConfiguration, &cfg); err != nil {
			return idmodel.LDAPConfig{}, err
		}
	}
	return fromLegacyLDAP(cfg), nil
}

func (r *DirectoryRepository) SaveLDAPConfigRaw(ctx context.Context, rawJSON []byte) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("DirectoryRepository.SaveLDAPConfigRaw must be called inside WithinPolicyTx")
	}
	state.LDAPConfiguration = rawJSON
	return nil
}

func (r *DirectoryRepository) ReadDirectoryState(ctx context.Context) (idmodel.DirectoryState, error) {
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

func (r *DirectoryRepository) ApplySyncPlan(ctx context.Context, plan idmodel.SyncPlan) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("DirectoryRepository.ApplySyncPlan must be called inside WithinPolicyTx")
	}
	state.Users = toDomainUsers(plan.Users)
	state.DepartmentParents = plan.DepartmentParents
	state.DepartmentNames = plan.DepartmentNames
	state.Groups = plan.Groups
	memberships := make(map[string]domain.Membership, len(plan.Memberships))
	for id, m := range plan.Memberships {
		memberships[id] = domain.Membership{
			Departments: m.Departments,
			Groups:      m.Groups,
		}
	}
	state.Memberships = memberships
	if len(plan.DisabledUserIDs) > 0 {
		disabledSet := make(map[string]bool, len(plan.DisabledUserIDs))
		for _, id := range plan.DisabledUserIDs {
			disabledSet[id] = true
		}
		for i := range state.Devices {
			if disabledSet[state.Devices[i].UserID] {
				state.Devices[i].Enabled, state.Devices[i].Pending = false, false
			}
		}
	}
	return nil
}

func (r *DirectoryRepository) ListDisabledSourceDevices(ctx context.Context, source string) ([]string, []string, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, nil, err
	}
	sourceUsers := make(map[string]bool)
	var disabledUsers []string
	for _, u := range state.Users {
		if u.Source == source {
			sourceUsers[u.ID] = true
			if !u.Deleted && (!u.Enabled || u.SourceDisabled) {
				disabledUsers = append(disabledUsers, u.ID)
			}
		}
	}
	var revocableDevices []string
	for _, d := range state.Devices {
		if d.SiteID != "" || !sourceUsers[d.UserID] {
			continue
		}
		if !d.Enabled && !d.Revoked && !d.Pending {
			revocableDevices = append(revocableDevices, d.ID)
		}
	}
	return disabledUsers, revocableDevices, nil
}

func fromLegacyLDAP(c directory.LDAP) idmodel.LDAPConfig {
	return idmodel.LDAPConfig{
		ID:               c.ID,
		URL:              c.URL,
		StartTLS:         c.StartTLS,
		BindDN:           c.BindDN,
		Password:         c.Password,
		PasswordFile:     c.PasswordFile,
		BaseDN:           c.BaseDN,
		UserFilter:       c.UserFilter,
		GroupFilter:      c.GroupFilter,
		DepartmentFilter: c.DepartmentFilter,
		Fields: idmodel.LDAPFields{
			UserID:           c.Fields.UserID,
			Username:         c.Fields.Username,
			UserName:         c.Fields.UserName,
			UserDepartment:   c.Fields.UserDepartment,
			DepartmentID:     c.Fields.DepartmentID,
			DepartmentName:   c.Fields.DepartmentName,
			DepartmentParent: c.Fields.DepartmentParent,
			GroupID:          c.Fields.GroupID,
			GroupName:        c.Fields.GroupName,
			GroupMember:      c.Fields.GroupMember,
			GroupMemberBy:    c.Fields.GroupMemberBy,
			Disabled:         c.Fields.Disabled,
			DisabledValue:    c.Fields.DisabledValue,
		},
		SyncIntervalMinutes: c.SyncIntervalMinutes,
	}
}
