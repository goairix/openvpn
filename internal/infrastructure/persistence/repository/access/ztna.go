package access

import (
	"context"
	"errors"
	"slices"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// ZTNARepository implements domain/access/repository.ZTNARepository over PolicyCommitter.
type ZTNARepository struct {
	committer *uow.PolicyCommitter
}

var _ accessrepo.ZTNARepository = (*ZTNARepository)(nil)

// NewZTNARepository constructs a ZTNARepository.
func NewZTNARepository(committer *uow.PolicyCommitter) *ZTNARepository {
	return &ZTNARepository{committer: committer}
}

func (r *ZTNARepository) ListApps(ctx context.Context) ([]accessmodel.ZTNAApp, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]accessmodel.ZTNAApp, len(state.ZTNAApps))
	for i, a := range state.ZTNAApps {
		out[i] = fromDomainZTNAApp(a)
	}
	return out, nil
}

func (r *ZTNARepository) FindApp(ctx context.Context, id string) (accessmodel.ZTNAApp, bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return accessmodel.ZTNAApp{}, false, err
	}
	for _, a := range state.ZTNAApps {
		if a.ID == id {
			return fromDomainZTNAApp(a), true, nil
		}
	}
	return accessmodel.ZTNAApp{}, false, nil
}

func (r *ZTNARepository) SaveApp(ctx context.Context, app accessmodel.ZTNAApp) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("ZTNARepository.SaveApp must be called inside WithinPolicyTx")
	}
	stored := toDomainZTNAApp(app)
	for i := range state.ZTNAApps {
		if state.ZTNAApps[i].ID == stored.ID {
			state.ZTNAApps[i] = stored
			return nil
		}
	}
	state.ZTNAApps = append(state.ZTNAApps, stored)
	return nil
}

func (r *ZTNARepository) DeleteApp(ctx context.Context, id string) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("ZTNARepository.DeleteApp must be called inside WithinPolicyTx")
	}
	next := state.ZTNAApps[:0]
	for _, a := range state.ZTNAApps {
		if a.ID != id {
			next = append(next, a)
		}
	}
	state.ZTNAApps = next
	return nil
}

func (r *ZTNARepository) ResourceExists(ctx context.Context, resourceID string) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	if len(state.Resources[resourceID]) > 0 || len(state.ResourceDomains[resourceID]) > 0 {
		return true, nil
	}
	return false, nil
}

func (r *ZTNARepository) CanManageModule(ctx context.Context, actorID, module string) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	for _, u := range state.Users {
		if u.ID == actorID {
			if !u.Enabled || u.Deleted || !u.Admin {
				return false, nil
			}
			if u.SuperAdmin {
				return true, nil
			}
			return slices.Contains(u.Modules, domain.Module(module)), nil
		}
	}
	return false, nil
}

func fromDomainZTNAApp(a domain.ZTNAApp) accessmodel.ZTNAApp {
	return accessmodel.ZTNAApp{
		ID:                    a.ID,
		Name:                  a.Name,
		ResourceID:            a.ResourceID,
		UpstreamURL:           a.UpstreamURL,
		PublicHost:            a.PublicHost,
		AllowWebSocket:        a.AllowWebSocket,
		InsecureSkipVerify:    a.InsecureSkipVerify,
		StripPrefix:           a.StripPrefix,
		DisableSubpathRewrite: a.DisableSubpathRewrite,
		InjectIdentityHeaders: a.InjectIdentityHeaders,
		Enabled:               a.Enabled,
		Description:           a.Description,
	}
}

func toDomainZTNAApp(a accessmodel.ZTNAApp) domain.ZTNAApp {
	return domain.ZTNAApp{
		ID:                    a.ID,
		Name:                  a.Name,
		ResourceID:            a.ResourceID,
		UpstreamURL:           a.UpstreamURL,
		PublicHost:            a.PublicHost,
		AllowWebSocket:        a.AllowWebSocket,
		InsecureSkipVerify:    a.InsecureSkipVerify,
		StripPrefix:           a.StripPrefix,
		DisableSubpathRewrite: a.DisableSubpathRewrite,
		InjectIdentityHeaders: a.InjectIdentityHeaders,
		Enabled:               a.Enabled,
		Description:           a.Description,
	}
}
