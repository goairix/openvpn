package access

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// GrantRepository implements domain/access/repository.GrantRepository over PolicyCommitter.
type GrantRepository struct {
	committer *uow.PolicyCommitter
}

var _ accessrepo.GrantRepository = (*GrantRepository)(nil)

// NewGrantRepository creates a GrantRepository backed by committer.
func NewGrantRepository(committer *uow.PolicyCommitter) *GrantRepository {
	return &GrantRepository{committer: committer}
}

func (r *GrantRepository) SubjectExists(ctx context.Context, kind accessmodel.SubjectKind, subjectID string) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	switch kind {
	case accessmodel.UserSubject:
		return slices.ContainsFunc(state.Users, func(u domain.User) bool { return u.ID == subjectID && !u.Deleted }), nil
	case accessmodel.DepartmentSubject:
		_, ok := state.DepartmentParents[subjectID]
		return ok, nil
	case accessmodel.GroupSubject:
		_, ok := state.Groups[subjectID]
		return ok, nil
	default:
		return false, nil
	}
}

func (r *GrantRepository) Upsert(ctx context.Context, grant accessmodel.Grant) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("GrantRepository.Upsert must be called inside WithinPolicyTx")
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
		state.Grants[idx].ExpiresAt = dg.ExpiresAt
		state.Grants[idx].TemplateID = dg.TemplateID
		state.Grants[idx].Condition = dg.Condition
	} else {
		state.Grants = append(state.Grants, dg)
	}
	return nil
}

func (r *GrantRepository) Remove(ctx context.Context, grant accessmodel.Grant) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("GrantRepository.Remove must be called inside WithinPolicyTx")
	}
	dg := domain.Grant{
		Kind:       domain.SubjectKind(grant.Kind),
		SubjectID:  grant.SubjectID,
		TargetKind: domain.TargetKind(grant.TargetKind),
		ResourceID: grant.ResourceID,
	}
	state.Grants = slices.DeleteFunc(state.Grants, func(g domain.Grant) bool { return g.SameKey(dg) })
	return nil
}

func (r *GrantRepository) RemoveByResource(ctx context.Context, resourceID string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("GrantRepository.RemoveByResource must be called inside WithinPolicyTx")
	}
	state.Grants = slices.DeleteFunc(state.Grants, func(g domain.Grant) bool {
		return g.TargetKind.Effective() == domain.TargetResource && g.ResourceID == resourceID
	})
	return nil
}

func (r *GrantRepository) ReplaceUserGrants(ctx context.Context, userID string, resourceIDs []string, now time.Time) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("GrantRepository.ReplaceUserGrants must be called inside WithinPolicyTx")
	}
	existingExpiry := make(map[string]*time.Time)
	for _, g := range state.Grants {
		if g.Kind == domain.UserSubject && g.SubjectID == userID && g.TargetKind.Effective() == domain.TargetResource && !g.IsExpired(now) && g.ExpiresAt != nil {
			t := g.ExpiresAt.UTC()
			existingExpiry[g.ResourceID] = &t
		}
	}
	state.Grants = slices.DeleteFunc(state.Grants, func(g domain.Grant) bool {
		return g.Kind == domain.UserSubject && g.SubjectID == userID && g.TargetKind.Effective() == domain.TargetResource
	})
	for _, resID := range resourceIDs {
		grant := domain.Grant{
			Kind:       domain.UserSubject,
			SubjectID:  userID,
			ResourceID: resID,
			ExpiresAt:  existingExpiry[resID],
		}
		if !slices.ContainsFunc(state.Grants, func(existing domain.Grant) bool { return existing.SameKey(grant) }) {
			state.Grants = append(state.Grants, grant)
		}
	}
	return nil
}

func (r *GrantRepository) CountExpiredBefore(ctx context.Context, now time.Time) (int, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, g := range state.Grants {
		if g.IsExpired(now) {
			count++
		}
	}
	return count, nil
}

func (r *GrantRepository) ExpireBefore(ctx context.Context, now time.Time) (int, error) {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return 0, errors.New("GrantRepository.ExpireBefore must be called inside WithinPolicyTx")
	}
	removed := 0
	kept := state.Grants[:0]
	for _, g := range state.Grants {
		if g.IsExpired(now) {
			removed++
			continue
		}
		kept = append(kept, g)
	}
	state.Grants = kept
	return removed, nil
}

func (r *GrantRepository) LoadSimulationContext(ctx context.Context) (accessmodel.SimulationContext, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return accessmodel.SimulationContext{}, err
	}
	var wg *accessmodel.WireGuardSettings
	if state.WireGuard != nil {
		var mp *valueobject.UDPPortRange
		if state.WireGuard.MappingPorts != nil {
			rng := valueobject.UDPPortRange{Start: state.WireGuard.MappingPorts.Start, End: state.WireGuard.MappingPorts.End}
			mp = &rng
		}
		w := accessmodel.WireGuardSettings{
			MappingPorts:    mp,
			Enabled:         state.WireGuard.Enabled,
			Port:            state.WireGuard.Port,
			PublicHost:      state.WireGuard.PublicHost,
			TunnelNetwork:   state.WireGuard.TunnelNetwork,
			TunnelNetworkV6: state.WireGuard.TunnelNetworkV6,
			MTU:             state.WireGuard.MTU,
			SplitDNS:        state.WireGuard.SplitDNS,
			SplitDNSDomains: state.WireGuard.SplitDNSDomains,
			EnablePSK:       state.WireGuard.EnablePSK,
			PSKGeneration:   state.WireGuard.PSKGeneration,
		}
		wg = &w
	}
	sites := make(map[string]accessmodel.SiteView, len(state.Sites))
	for id, s := range state.Sites {
		sites[id] = toSiteView(s)
	}
	users := make([]accessmodel.SimulationUser, len(state.Users))
	for i, u := range state.Users {
		m := state.Memberships[u.ID]
		users[i] = accessmodel.SimulationUser{
			ID:             u.ID,
			Username:       u.Username,
			DisplayName:    u.DisplayName,
			Enabled:        u.Enabled,
			SourceDisabled: u.SourceDisabled,
			NeedsReview:    u.NeedsReview,
			Deleted:        u.Deleted,
			Departments:    m.Departments,
			Groups:         m.Groups,
		}
	}
	devices := make([]accessmodel.PolicyDevice, len(state.Devices))
	for i, d := range state.Devices {
		devices[i] = accessmodel.PolicyDevice{
			ID:             d.ID,
			Name:           d.Name,
			UserID:         d.UserID,
			SiteID:         d.SiteID,
			Protocol:       valueobject.VPNProtocol(d.Protocol),
			PublicKey:      d.PublicKey,
			TunnelIP:       d.TunnelIP,
			ExportedRoutes: d.ExportedRoutes,
			Enabled:        d.Enabled,
			Pending:        d.Pending,
			Revoked:        d.Revoked,
		}
	}
	resources := make(map[string]valueobject.ResourceAddresses, len(state.Resources))
	for id, addrs := range state.Resources {
		resources[id] = valueobject.ResourceAddresses(addrs)
	}
	ports := make(map[string][]valueobject.PortRule, len(state.ResourcePorts))
	for id, rules := range state.ResourcePorts {
		converted := make([]valueobject.PortRule, len(rules))
		for i, pr := range rules {
			converted[i] = valueobject.PortRule{Protocol: pr.Protocol, From: pr.From, To: pr.To}
		}
		ports[id] = converted
	}
	groups := make(map[string]accessmodel.ResourceGroup, len(state.ResourceGroups))
	for id, g := range state.ResourceGroups {
		groups[id] = accessmodel.ResourceGroup{
			ID:               g.ID,
			Name:             g.Name,
			Description:      g.Description,
			ResourceIDs:      g.ResourceIDs,
			Tags:             g.Tags,
			OwnerIDs:         g.OwnerIDs,
			Requestable:      g.Requestable,
			MaxGrantTTLHours: g.MaxGrantTTLHours,
			RequireStepUp:    g.RequireStepUp,
			GatewayGroupID:   g.GatewayGroupID,
		}
	}
	metadata := make(map[string]accessmodel.ResourceMeta, len(state.ResourceMetadata))
	for id, m := range state.ResourceMetadata {
		metadata[id] = accessmodel.ResourceMeta{
			Description:      m.Description,
			Tags:             m.Tags,
			OwnerIDs:         m.OwnerIDs,
			Requestable:      m.Requestable,
			MaxGrantTTLHours: m.MaxGrantTTLHours,
			RequireStepUp:    m.RequireStepUp,
			GatewayGroupID:   m.GatewayGroupID,
			AllowICMP:        m.AllowICMP,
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
	var ovpnNet, ovpnNetV6 netip.Prefix
	if state.Instance != nil {
		ovpnNet = state.Instance.TunnelNetwork
		ovpnNetV6 = state.Instance.TunnelNetworkV6
	}
	return accessmodel.SimulationContext{
		OpenVPNTunnelNetwork:   ovpnNet,
		OpenVPNTunnelNetworkV6: ovpnNetV6,
		OpenVPNConfigured:      state.Instance != nil,
		WireGuard:              wg,
		Sites:                  sites,
		ResourceSites:          state.ResourceSites,
		Users:                  users,
		Devices:                devices,
		DepartmentParents:      state.DepartmentParents,
		DepartmentNames:        state.DepartmentNames,
		Groups:                 state.Groups,
		Resources:              resources,
		ResourceDomains:        state.ResourceDomains,
		ResourceNames:          state.ResourceNames,
		ResourcePorts:          ports,
		ResourceGroups:         groups,
		ResourceMetadata:       metadata,
		Grants:                 grants,
		GlobalRequireStepUp:    state.SecurityPolicy.DataPlaneReAuthHours > 0,
	}, nil
}
