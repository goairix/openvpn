package access

import (
	"context"
	"slices"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// AccessRequestRepository implements domain/access/repository.AccessRequestRepository over SQL Store.
type AccessRequestRepository struct {
	db *store.Store
}

var _ accessrepo.AccessRequestRepository = (*AccessRequestRepository)(nil)

// NewAccessRequestRepository constructs an AccessRequestRepository.
func NewAccessRequestRepository(db *store.Store) *AccessRequestRepository {
	return &AccessRequestRepository{db: db}
}

func (r *AccessRequestRepository) Create(ctx context.Context, req accessmodel.AccessRequest) error {
	return r.db.CreateAccessRequest(ctx, req)
}

func (r *AccessRequestRepository) GetByID(ctx context.Context, id string) (accessmodel.AccessRequest, bool, error) {
	return r.db.GetAccessRequest(ctx, id)
}

func (r *AccessRequestRepository) List(ctx context.Context, filter accessmodel.AccessRequestFilter) (accessmodel.AccessRequestPage, error) {
	return r.db.ListAccessRequests(ctx, filter)
}

func (r *AccessRequestRepository) CountPendingByRequester(ctx context.Context, requesterID string) (int, error) {
	return r.db.CountPendingAccessRequestsByRequester(ctx, requesterID)
}

func (r *AccessRequestRepository) HasPendingForTarget(ctx context.Context, requesterID string, kind accessmodel.TargetKind, targetID string) (bool, error) {
	return r.db.HasPendingAccessRequestForTarget(ctx, requesterID, kind, targetID)
}

func (r *AccessRequestRepository) CancelCAS(ctx context.Context, id, requesterID string, updatedAt time.Time) (bool, error) {
	return r.db.CancelAccessRequestCAS(ctx, id, requesterID, updatedAt)
}

func (r *AccessRequestRepository) DecideCAS(
	ctx context.Context,
	id string,
	status accessmodel.AccessRequestStatus,
	reviewerID, reviewerUsername, comment, grantedExpiresAt string,
	now time.Time,
) (bool, error) {
	return r.db.DecideAccessRequestCAS(ctx, id, status, reviewerID, reviewerUsername, comment, grantedExpiresAt, now)
}

func (r *AccessRequestRepository) ExpirePendingBefore(ctx context.Context, now time.Time) (int, error) {
	return r.db.ExpirePendingAccessRequests(ctx, now)
}

// RequestCatalogRepository reads governance metadata and active grants from PolicyCommitter.
type RequestCatalogRepository struct {
	committer *uow.PolicyCommitter
}

var _ accessrepo.RequestCatalogRepository = (*RequestCatalogRepository)(nil)

// NewRequestCatalogRepository constructs a RequestCatalogRepository.
func NewRequestCatalogRepository(committer *uow.PolicyCommitter) *RequestCatalogRepository {
	return &RequestCatalogRepository{committer: committer}
}

func (r *RequestCatalogRepository) LoadRequestCatalog(ctx context.Context) (accessmodel.RequestCatalog, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return accessmodel.RequestCatalog{}, err
	}
	users := make(map[string]accessmodel.RequestCatalogUser, len(state.Users))
	for _, u := range state.Users {
		users[u.ID] = accessmodel.RequestCatalogUser{
			ID:             u.ID,
			Username:       u.Username,
			DisplayName:    u.DisplayName,
			Enabled:        u.Enabled,
			SourceDisabled: u.SourceDisabled,
			Deleted:        u.Deleted,
		}
	}
	targets := make(map[accessmodel.TargetRef]accessmodel.RequestCatalogTarget, len(state.Resources)+len(state.ResourceGroups))
	for id := range state.Resources {
		meta := state.ResourceMetadata[id]
		name := state.ResourceNames[id]
		if name == "" {
			name = id
		}
		targets[accessmodel.TargetRef{Kind: accessmodel.TargetResource, ID: id}] = accessmodel.RequestCatalogTarget{
			Kind:             accessmodel.TargetResource,
			ID:               id,
			Name:             name,
			Description:      meta.Description,
			Tags:             slices.Clone(meta.Tags),
			OwnerIDs:         slices.Clone(meta.OwnerIDs),
			Requestable:      meta.Requestable,
			MaxGrantTTLHours: meta.MaxGrantTTLHours,
			RequireStepUp:    meta.RequireStepUp,
		}
	}
	for id, g := range state.ResourceGroups {
		targets[accessmodel.TargetRef{Kind: accessmodel.TargetGroup, ID: id}] = accessmodel.RequestCatalogTarget{
			Kind:             accessmodel.TargetGroup,
			ID:               id,
			Name:             g.Name,
			Description:      g.Description,
			Tags:             slices.Clone(g.Tags),
			OwnerIDs:         slices.Clone(g.OwnerIDs),
			Requestable:      g.Requestable,
			MaxGrantTTLHours: g.MaxGrantTTLHours,
			RequireStepUp:    g.RequireStepUp,
		}
	}
	grants := make([]accessmodel.Grant, len(state.Grants))
	for i, g := range state.Grants {
		grants[i] = accessmodel.Grant{
			Kind:       accessmodel.SubjectKind(g.Kind),
			SubjectID:  g.SubjectID,
			TargetKind: accessmodel.TargetKind(g.TargetKind),
			ResourceID: g.ResourceID,
			ExpiresAt:  g.ExpiresAt,
			TemplateID: g.TemplateID,
			Condition:  fromStatedocCondition(g.Condition),
		}
	}
	return accessmodel.RequestCatalog{
		Users:           users,
		DepartmentNames: state.DepartmentNames,
		GroupNames:      state.Groups,
		Targets:         targets,
		Grants:          grants,
	}, nil
}
