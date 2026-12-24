// Package access implements persistence repositories for resources and access grants.
package access

import (
	"context"
	"errors"
	"slices"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// ResourceRepository implements domain/access/repository.ResourceRepository over PolicyCommitter.
type ResourceRepository struct {
	committer *uow.PolicyCommitter
}

var _ accessrepo.ResourceRepository = (*ResourceRepository)(nil)

// NewResourceRepository creates a ResourceRepository backed by committer.
func NewResourceRepository(committer *uow.PolicyCommitter) *ResourceRepository {
	return &ResourceRepository{committer: committer}
}

func (r *ResourceRepository) Exists(ctx context.Context, id string) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	if _, ok := state.Resources[id]; ok {
		return true, nil
	}
	_, ok := state.ResourceDomains[id]
	return ok, nil
}

func (r *ResourceRepository) GroupExists(ctx context.Context, id string) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	_, ok := state.ResourceGroups[id]
	return ok, nil
}

func (r *ResourceRepository) FindSite(ctx context.Context, siteID string) (accessmodel.SiteView, bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return accessmodel.SiteView{}, false, err
	}
	site, ok := state.Sites[siteID]
	if !ok {
		return accessmodel.SiteView{}, false, nil
	}
	return toSiteView(site), true, nil
}

func (r *ResourceRepository) Save(ctx context.Context, resource accessmodel.Resource) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("ResourceRepository.Save must be called inside WithinPolicyTx")
	}
	if state.Resources == nil {
		state.Resources = make(map[string]domain.ResourceAddresses)
	}
	if state.ResourceNames == nil {
		state.ResourceNames = make(map[string]string)
	}
	if state.ResourceSites == nil {
		state.ResourceSites = make(map[string]string)
	}
	state.Resources[resource.ID] = domain.ResourceAddresses(resource.Addresses)
	state.ResourceNames[resource.ID] = resource.Name
	if len(resource.Domains) == 0 {
		delete(state.ResourceDomains, resource.ID)
	} else {
		if state.ResourceDomains == nil {
			state.ResourceDomains = make(map[string][]string)
		}
		state.ResourceDomains[resource.ID] = slices.Clone(resource.Domains)
	}
	if resource.SiteID == "" {
		delete(state.ResourceSites, resource.ID)
	} else {
		state.ResourceSites[resource.ID] = resource.SiteID
	}
	if len(resource.Ports) == 0 {
		delete(state.ResourcePorts, resource.ID)
	} else {
		if state.ResourcePorts == nil {
			state.ResourcePorts = make(map[string][]domain.PortRule)
		}
		ports := make([]domain.PortRule, len(resource.Ports))
		for i, p := range resource.Ports {
			ports[i] = domain.PortRule{Protocol: p.Protocol, From: p.From, To: p.To}
		}
		state.ResourcePorts[resource.ID] = ports
	}
	if resource.Meta.IsEmpty() {
		delete(state.ResourceMetadata, resource.ID)
	} else {
		if state.ResourceMetadata == nil {
			state.ResourceMetadata = make(map[string]domain.ResourceMeta)
		}
		state.ResourceMetadata[resource.ID] = domain.ResourceMeta{
			Description:      resource.Meta.Description,
			Tags:             resource.Meta.Tags,
			OwnerIDs:         resource.Meta.OwnerIDs,
			Requestable:      resource.Meta.Requestable,
			MaxGrantTTLHours: resource.Meta.MaxGrantTTLHours,
			RequireStepUp:    resource.Meta.RequireStepUp,
			GatewayGroupID:   resource.Meta.GatewayGroupID,
			AllowICMP:        resource.Meta.AllowICMP,
		}
	}
	return nil
}

func (r *ResourceRepository) Delete(ctx context.Context, id string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("ResourceRepository.Delete must be called inside WithinPolicyTx")
	}
	delete(state.Resources, id)
	delete(state.ResourceDomains, id)
	delete(state.ResourceNames, id)
	delete(state.ResourceSites, id)
	delete(state.ResourcePorts, id)
	delete(state.ResourceMetadata, id)
	for gid, grp := range state.ResourceGroups {
		if idx := slices.Index(grp.ResourceIDs, id); idx >= 0 {
			grp.ResourceIDs = slices.Delete(slices.Clone(grp.ResourceIDs), idx, idx+1)
			state.ResourceGroups[gid] = grp
		}
	}
	for tid, tmpl := range state.AccessTemplates {
		if idx := slices.Index(tmpl.ResourceIDs, id); idx >= 0 {
			tmpl.ResourceIDs = slices.Delete(slices.Clone(tmpl.ResourceIDs), idx, idx+1)
			state.AccessTemplates[tid] = tmpl
		}
	}
	return nil
}

func toSiteView(s domain.Site) accessmodel.SiteView {
	mappings := make([]valueobject.PrefixMapping, len(s.Mappings))
	for i, m := range s.Mappings {
		mappings[i] = valueobject.PrefixMapping{Real: m.Real, Access: m.Access}
	}
	return accessmodel.SiteView{
		ID:            s.ID,
		Name:          s.Name,
		Protocol:      valueobject.VPNProtocol(s.Protocol),
		AccessMode:    accessmodel.SiteAccessMode(s.AccessMode),
		TunnelAddress: s.TunnelAddress,
		Prefixes:      s.Prefixes,
		Mappings:      mappings,
		MappingPort:   s.MappingPort,
		Enabled:       s.Enabled,
		Deleted:       s.Deleted,
	}
}
