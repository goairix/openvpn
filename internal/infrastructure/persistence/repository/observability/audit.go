// Package observability implements persistence repositories for audit events, alert rules, and session history.
package observability

import (
	"context"
	"strings"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// AuditBackend is the minimal storage backend needed by the audit repository during incremental migration.
type AuditBackend interface {
	State(ctx context.Context) (domain.State, error)
	Audit(ctx context.Context) ([]domain.Event, error)
	Record(ctx context.Context, actor, action string) error
}

type sqlAuditQuerier interface {
	AuditQuery(ctx context.Context, filter domain.AuditFilter) ([]domain.Event, int, error)
}

// AuditRepository implements domain/observability/repository.AuditRepository over the SQL store or legacy ManagementStore.
type AuditRepository struct {
	backend AuditBackend
}

var _ obsrepo.AuditRepository = (*AuditRepository)(nil)

// NewAuditRepository creates an AuditRepository backed by backend.
func NewAuditRepository(backend AuditBackend) *AuditRepository {
	return &AuditRepository{backend: backend}
}

func (r *AuditRepository) SupportsSQLQuery() bool {
	_, ok := r.backend.(sqlAuditQuerier)
	return ok
}

func (r *AuditRepository) Query(ctx context.Context, filter obsmodel.AuditFilter) ([]obsmodel.AuditEvent, int, error) {
	querier, ok := r.backend.(sqlAuditQuerier)
	if !ok {
		all, err := r.All(ctx)
		return all, len(all), err
	}
	events, total, err := querier.AuditQuery(ctx, domain.AuditFilter{
		Actor:        filter.Actor,
		ActionPrefix: filter.ActionPrefix,
		From:         filter.From,
		To:           filter.To,
		Limit:        filter.Limit,
		Offset:       filter.Offset,
	})
	if err != nil {
		return nil, 0, err
	}
	return toAuditEvents(events), total, nil
}

func (r *AuditRepository) All(ctx context.Context) ([]obsmodel.AuditEvent, error) {
	events, err := r.backend.Audit(ctx)
	if err != nil {
		return nil, err
	}
	return toAuditEvents(events), nil
}

func (r *AuditRepository) Record(ctx context.Context, actor, action string) error {
	return r.backend.Record(ctx, actor, action)
}

func (r *AuditRepository) Catalog(ctx context.Context) (obsmodel.AuditCatalog, error) {
	state, err := r.backend.State(ctx)
	if err != nil {
		return obsmodel.AuditCatalog{}, err
	}
	return BuildCatalogFromState(state), nil
}

// BuildCatalogFromState constructs an AuditCatalog from a domain.State snapshot.
func BuildCatalogFromState(state domain.State) obsmodel.AuditCatalog {
	users := make(map[string]string, len(state.Users))
	for _, user := range state.Users {
		name := user.Username
		if user.DisplayName != "" && user.DisplayName != name {
			name = user.DisplayName + "（" + name + "）"
		}
		users[user.ID] = name
	}
	userLabel := func(id string) string {
		if id == "system" {
			return "系统"
		}
		if name := users[id]; name != "" {
			return name
		}
		if strings.HasPrefix(id, "local:") {
			return strings.TrimPrefix(id, "local:")
		}
		if id == "admin" {
			return "管理员"
		}
		return "用户（名称未留存）"
	}
	resources := make(map[string]string, len(state.ResourceNames))
	for id, name := range state.ResourceNames {
		resources[id] = name
	}
	sites := make(map[string]string, len(state.Sites))
	for id, site := range state.Sites {
		sites[id] = site.Name
	}
	depts := make(map[string]string, len(state.DepartmentNames))
	for id, name := range state.DepartmentNames {
		depts[id] = name
	}
	groups := make(map[string]string, len(state.Groups))
	for id, name := range state.Groups {
		groups[id] = name
	}
	owners := make(map[string]string, len(state.Devices))
	for _, device := range state.Devices {
		if device.SiteID != "" {
			owners[device.ID] = "节点：" + state.Sites[device.SiteID].Name
		} else {
			owners[device.ID] = userLabel(device.UserID)
		}
	}
	return obsmodel.AuditCatalog{
		UserNames:       users,
		ResourceNames:   resources,
		SiteNames:       sites,
		DepartmentNames: depts,
		GroupNames:      groups,
		DeviceOwners:    owners,
	}
}

func toAuditEvents(src []domain.Event) []obsmodel.AuditEvent {
	out := make([]obsmodel.AuditEvent, len(src))
	for i, ev := range src {
		out[i] = obsmodel.AuditEvent{
			At:     ev.At,
			Actor:  ev.Actor,
			Action: ev.Action,
		}
	}
	return out
}
