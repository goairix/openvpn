package access

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// GovernanceRepository implements domain/access/repository.GovernanceRepository over PolicyCommitter.
type GovernanceRepository struct {
	committer *uow.PolicyCommitter
}

var _ accessrepo.GovernanceRepository = (*GovernanceRepository)(nil)

// NewGovernanceRepository creates a GovernanceRepository backed by committer.
func NewGovernanceRepository(committer *uow.PolicyCommitter) *GovernanceRepository {
	return &GovernanceRepository{committer: committer}
}

func (r *GovernanceRepository) ListResourceGroups(ctx context.Context) ([]accessmodel.ResourceGroup, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]accessmodel.ResourceGroup, 0, len(state.ResourceGroups))
	for _, g := range state.ResourceGroups {
		out = append(out, toDomainResourceGroup(g))
	}
	slices.SortFunc(out, func(a, b accessmodel.ResourceGroup) int {
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func (r *GovernanceRepository) GetResourceGroup(ctx context.Context, id string) (accessmodel.ResourceGroup, bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return accessmodel.ResourceGroup{}, false, err
	}
	g, ok := state.ResourceGroups[id]
	if !ok {
		return accessmodel.ResourceGroup{}, false, nil
	}
	return toDomainResourceGroup(g), true, nil
}

func (r *GovernanceRepository) SaveResourceGroup(ctx context.Context, group accessmodel.ResourceGroup) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("GovernanceRepository.SaveResourceGroup must be called inside WithinPolicyTx")
	}
	if state.ResourceGroups == nil {
		state.ResourceGroups = make(map[string]domain.ResourceGroup)
	}
	state.ResourceGroups[group.ID] = domain.ResourceGroup{
		ID:               group.ID,
		Name:             group.Name,
		Description:      group.Description,
		ResourceIDs:      slices.Clone(group.ResourceIDs),
		Tags:             slices.Clone(group.Tags),
		OwnerIDs:         slices.Clone(group.OwnerIDs),
		Requestable:      group.Requestable,
		MaxGrantTTLHours: group.MaxGrantTTLHours,
		RequireStepUp:    group.RequireStepUp,
		GatewayGroupID:   group.GatewayGroupID,
	}
	return nil
}

func (r *GovernanceRepository) DeleteResourceGroup(ctx context.Context, id string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("GovernanceRepository.DeleteResourceGroup must be called inside WithinPolicyTx")
	}
	delete(state.ResourceGroups, id)
	state.Grants = slices.DeleteFunc(state.Grants, func(g domain.Grant) bool {
		return g.TargetKind.Effective() == domain.TargetGroup && g.ResourceID == id
	})
	for tid, tmpl := range state.AccessTemplates {
		if idx := slices.Index(tmpl.GroupIDs, id); idx >= 0 {
			tmpl.GroupIDs = slices.Delete(slices.Clone(tmpl.GroupIDs), idx, idx+1)
			state.AccessTemplates[tid] = tmpl
		}
	}
	return nil
}

func (r *GovernanceRepository) ListAccessTemplates(ctx context.Context) ([]accessmodel.AccessTemplate, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]accessmodel.AccessTemplate, 0, len(state.AccessTemplates))
	for _, t := range state.AccessTemplates {
		out = append(out, toDomainAccessTemplate(t))
	}
	slices.SortFunc(out, func(a, b accessmodel.AccessTemplate) int {
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func (r *GovernanceRepository) GetAccessTemplate(ctx context.Context, id string) (accessmodel.AccessTemplate, bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return accessmodel.AccessTemplate{}, false, err
	}
	t, ok := state.AccessTemplates[id]
	if !ok {
		return accessmodel.AccessTemplate{}, false, nil
	}
	return toDomainAccessTemplate(t), true, nil
}

func (r *GovernanceRepository) SaveAccessTemplate(ctx context.Context, tmpl accessmodel.AccessTemplate) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("GovernanceRepository.SaveAccessTemplate must be called inside WithinPolicyTx")
	}
	if state.AccessTemplates == nil {
		state.AccessTemplates = make(map[string]domain.AccessTemplate)
	}
	state.AccessTemplates[tmpl.ID] = domain.AccessTemplate{
		ID:              tmpl.ID,
		Name:            tmpl.Name,
		Description:     tmpl.Description,
		ResourceIDs:     slices.Clone(tmpl.ResourceIDs),
		GroupIDs:        slices.Clone(tmpl.GroupIDs),
		DefaultTTLHours: tmpl.DefaultTTLHours,
		Condition:       toStatedocCondition(tmpl.Condition),
	}
	return nil
}

func (r *GovernanceRepository) DeleteAccessTemplate(ctx context.Context, id string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("GovernanceRepository.DeleteAccessTemplate must be called inside WithinPolicyTx")
	}
	delete(state.AccessTemplates, id)
	return nil
}

func (r *GovernanceRepository) UpsertGrantKeepLonger(ctx context.Context, grant accessmodel.Grant, now time.Time) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("GovernanceRepository.UpsertGrantKeepLonger must be called inside WithinPolicyTx")
	}
	dg := domain.Grant{
		Kind:       domain.SubjectKind(grant.Kind),
		SubjectID:  grant.SubjectID,
		TargetKind: domain.TargetKind(grant.TargetKind),
		ResourceID: grant.ResourceID,
		ExpiresAt:  grant.ExpiresAt,
		TemplateID: grant.TemplateID,
		Condition:  toStatedocCondition(grant.Condition),
	}
	if dg.TargetKind == domain.TargetResource {
		dg.TargetKind = ""
	}
	if idx := slices.IndexFunc(state.Grants, func(g domain.Grant) bool { return g.SameKey(dg) }); idx >= 0 {
		existing := state.Grants[idx]
		if !existing.IsExpired(now) {
			// Preserve permanent grant over temporary, or later expiry over earlier expiry.
			if existing.ExpiresAt == nil {
				return nil
			}
			if dg.ExpiresAt != nil && !dg.ExpiresAt.After(*existing.ExpiresAt) {
				return nil
			}
		}
		state.Grants[idx].ExpiresAt = dg.ExpiresAt
		state.Grants[idx].TemplateID = dg.TemplateID
		if dg.Condition != nil {
			state.Grants[idx].Condition = dg.Condition
		}
		return nil
	}
	state.Grants = append(state.Grants, dg)
	return nil
}

func toDomainResourceGroup(g domain.ResourceGroup) accessmodel.ResourceGroup {
	return accessmodel.ResourceGroup{
		ID:               g.ID,
		Name:             g.Name,
		Description:      g.Description,
		ResourceIDs:      slices.Clone(g.ResourceIDs),
		Tags:             slices.Clone(g.Tags),
		OwnerIDs:         slices.Clone(g.OwnerIDs),
		Requestable:      g.Requestable,
		MaxGrantTTLHours: g.MaxGrantTTLHours,
		RequireStepUp:    g.RequireStepUp,
		GatewayGroupID:   g.GatewayGroupID,
	}
}

func toDomainAccessTemplate(t domain.AccessTemplate) accessmodel.AccessTemplate {
	return accessmodel.AccessTemplate{
		ID:              t.ID,
		Name:            t.Name,
		Description:     t.Description,
		ResourceIDs:     slices.Clone(t.ResourceIDs),
		GroupIDs:        slices.Clone(t.GroupIDs),
		DefaultTTLHours: t.DefaultTTLHours,
		Condition:       fromStatedocCondition(t.Condition),
	}
}

func toStatedocCondition(c *accessmodel.AccessCondition) *domain.AccessCondition {
	if c == nil || c.IsEmpty() {
		return nil
	}
	out := &domain.AccessCondition{
		AllowedSourceCIDRs: slices.Clone(c.AllowedSourceCIDRs),
		DeniedSourceCIDRs:  slices.Clone(c.DeniedSourceCIDRs),
		AllowedCountries:   slices.Clone(c.AllowedCountries),
		DeniedCountries:    slices.Clone(c.DeniedCountries),
	}
	if len(c.TimeWindows) > 0 {
		out.TimeWindows = make([]domain.TimeWindow, len(c.TimeWindows))
		for i, w := range c.TimeWindows {
			out.TimeWindows[i] = domain.TimeWindow{
				Timezone:    w.Timezone,
				Weekdays:    slices.Clone(w.Weekdays),
				StartMinute: w.StartMinute,
				EndMinute:   w.EndMinute,
			}
		}
	}
	return out
}

func fromStatedocCondition(c *domain.AccessCondition) *accessmodel.AccessCondition {
	if c == nil {
		return nil
	}
	out := &accessmodel.AccessCondition{
		AllowedSourceCIDRs: slices.Clone(c.AllowedSourceCIDRs),
		DeniedSourceCIDRs:  slices.Clone(c.DeniedSourceCIDRs),
		AllowedCountries:   slices.Clone(c.AllowedCountries),
		DeniedCountries:    slices.Clone(c.DeniedCountries),
	}
	if len(c.TimeWindows) > 0 {
		out.TimeWindows = make([]accessmodel.TimeWindow, len(c.TimeWindows))
		for i, w := range c.TimeWindows {
			out.TimeWindows[i] = accessmodel.TimeWindow{
				Timezone:    w.Timezone,
				Weekdays:    slices.Clone(w.Weekdays),
				StartMinute: w.StartMinute,
				EndMinute:   w.EndMinute,
			}
		}
	}
	return out
}
