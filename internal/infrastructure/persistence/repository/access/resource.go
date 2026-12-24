// Package access implements persistence repositories for resources and access grants.
package access

import (
	"context"
	"errors"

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
	_, ok := state.Resources[id]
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
	return nil
}

func (r *ResourceRepository) Delete(ctx context.Context, id string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("ResourceRepository.Delete must be called inside WithinPolicyTx")
	}
	delete(state.Resources, id)
	delete(state.ResourceNames, id)
	delete(state.ResourceSites, id)
	delete(state.ResourcePorts, id)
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
