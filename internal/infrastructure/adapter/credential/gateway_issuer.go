// Package credential provides infrastructure adapters for VPN credential issuance and device views.
package credential

import (
	"context"
	"slices"
	"time"

	crederr "github.com/goairix/openvpn/internal/domain/credential/errors"
	credmodel "github.com/goairix/openvpn/internal/domain/credential/model"
	credport "github.com/goairix/openvpn/internal/domain/credential/port"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	legacycred "github.com/goairix/openvpn/internal/infrastructure/pkg/credential"
)

// AuditRecorder appends read-side credential download audit records.
type AuditRecorder interface {
	Record(ctx context.Context, actor, action string) error
}

// GatewayBackendAdapter adapts *legacycred.Service to domain/credential/port.CredentialBackend.
type GatewayBackendAdapter struct {
	svc *legacycred.Service
}

var _ credport.CredentialBackend = (*GatewayBackendAdapter)(nil)

// NewGatewayBackendAdapter wraps svc (returns nil when svc is nil).
func NewGatewayBackendAdapter(svc *legacycred.Service) credport.CredentialBackend {
	if svc == nil {
		return nil
	}
	return &GatewayBackendAdapter{svc: svc}
}

func (a *GatewayBackendAdapter) DownloadOpenVPNDevice(ctx context.Context, userID, deviceID, name string) (credmodel.Delivery, error) {
	d, err := a.svc.DownloadForUserDevice(ctx, userID, deviceID, name)
	if err != nil {
		return credmodel.Delivery{}, err
	}
	return credmodel.Delivery{
		Protocol: valueobject.VPNProtocol(d.Protocol),
		DeviceID: d.DeviceID,
		Profile:  d.Profile,
	}, nil
}

func (a *GatewayBackendAdapter) DownloadWireGuardDevice(ctx context.Context, userID, deviceID, name string, includeDNS bool) (credmodel.Delivery, error) {
	d, err := a.svc.DownloadWireGuardDevice(ctx, userID, deviceID, name, includeDNS)
	if err != nil {
		return credmodel.Delivery{}, err
	}
	return credmodel.Delivery{
		Protocol: valueobject.VPNProtocol(d.Protocol),
		DeviceID: d.DeviceID,
		Profile:  d.Profile,
	}, nil
}

func (a *GatewayBackendAdapter) DownloadSiteProfile(ctx context.Context, actorID, siteID string) (credmodel.Delivery, error) {
	d, err := a.svc.DownloadForSite(ctx, actorID, siteID)
	if err != nil {
		return credmodel.Delivery{}, err
	}
	return credmodel.Delivery{
		Protocol: valueobject.VPNProtocol(d.Protocol),
		DeviceID: d.DeviceID,
		Profile:  d.Profile,
	}, nil
}

func (a *GatewayBackendAdapter) Revoke(ctx context.Context, deviceID, actorID string) error {
	return a.svc.Revoke(ctx, deviceID, actorID)
}

func (a *GatewayBackendAdapter) ReleaseDeletedSiteAddress(ctx context.Context, actorID, siteID string) error {
	return a.svc.ReleaseDeletedSiteAddress(ctx, actorID, siteID)
}

// DeviceReadRepositoryAdapter implements domain/credential/port.DeviceReadRepository over PolicyCommitter.
type DeviceReadRepositoryAdapter struct {
	committer  *uow.PolicyCommitter
	recorder   AuditRecorder
	certExpiry func(context.Context, string) (time.Time, error)
}

var _ credport.DeviceReadRepository = (*DeviceReadRepositoryAdapter)(nil)

// NewDeviceReadRepositoryAdapter constructs a DeviceReadRepositoryAdapter.
func NewDeviceReadRepositoryAdapter(
	committer *uow.PolicyCommitter,
	recorder AuditRecorder,
	certExpiry func(context.Context, string) (time.Time, error),
) *DeviceReadRepositoryAdapter {
	return &DeviceReadRepositoryAdapter{
		committer:  committer,
		recorder:   recorder,
		certExpiry: certExpiry,
	}
}

func (r *DeviceReadRepositoryAdapter) ListUserDeviceViews(
	ctx context.Context,
	userID string,
	includeExpiry bool,
) (credmodel.UserDevicesSnapshot, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return credmodel.UserDevicesSnapshot{}, err
	}
	out := make([]credmodel.DeviceView, 0)
	for _, d := range state.Devices {
		if d.UserID != userID || d.SiteID != "" || d.Revoked {
			continue
		}
		dev := credmodel.Device{
			ID:       d.ID,
			Name:     d.Name,
			Protocol: valueobject.VPNProtocol(d.Protocol.Effective()),
			TunnelIP: d.TunnelIP,
			Enabled:  d.Enabled,
			Pending:  d.Pending,
			Revoked:  d.Revoked,
		}
		item := credmodel.DeviceView{
			ID:       dev.ID,
			Name:     dev.DisplayName(),
			Protocol: dev.Protocol,
			TunnelIP: dev.TunnelIP.String(),
			Status:   dev.StatusLabel(),
		}
		if !d.CreatedAt.IsZero() {
			item.CreatedAt = d.CreatedAt.UTC().Format(time.RFC3339)
		}
		if dev.Protocol == valueobject.ProtocolWireGuard {
			item.RoutesNeedUpdate = legacycred.WireGuardDeviceRoutesNeedUpdate(state, userID, d.ID)
		} else if includeExpiry && r.certExpiry != nil && d.Enabled && !d.Pending {
			if expiry, err := r.certExpiry(ctx, d.ID); err == nil && !expiry.IsZero() {
				item.CertExpiresAt = expiry.UTC().Format(time.RFC3339)
				item.ExpiringSoon = time.Until(expiry) < legacycred.ClientCertRenewalWindow
			}
		}
		out = append(out, item)
	}
	return credmodel.UserDevicesSnapshot{
		Devices:               out,
		MaxDevicesPerProtocol: state.EffectiveMaxDevicesPerProtocol(),
	}, nil
}

func (r *DeviceReadRepositoryAdapter) UserOwnsActiveDevice(ctx context.Context, userID, deviceID string) (bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	for _, d := range state.Devices {
		if d.ID == deviceID && d.UserID == userID && d.SiteID == "" && !d.Revoked {
			return true, nil
		}
	}
	return false, nil
}

func (r *DeviceReadRepositoryAdapter) ListActiveUserWireGuardDeviceIDs(ctx context.Context, userID string) ([]string, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, d := range state.Devices {
		if d.UserID == userID && d.SiteID == "" && d.Protocol == domain.ProtocolWireGuard && !d.Revoked {
			ids = append(ids, d.ID)
		}
	}
	return ids, nil
}

func (r *DeviceReadRepositoryAdapter) CanAdminManageUser(ctx context.Context, actorID, targetUserID string) error {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return err
	}
	target := state.User(targetUserID)
	if target.ID == "" || target.Deleted {
		return crederr.ErrDeviceNotFound.WithMessage("账号不存在")
	}
	if err := state.CanManageAccount(actorID, target); err != nil {
		return crederr.ErrForbidden
	}
	return nil
}

func (r *DeviceReadRepositoryAdapter) RecordAudit(ctx context.Context, actor, action string) error {
	if r.recorder == nil {
		return nil
	}
	return r.recorder.Record(ctx, actor, action)
}

func (r *DeviceReadRepositoryAdapter) ReadSiteSpec(ctx context.Context, siteID string) (credmodel.SiteCredentialSpec, bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return credmodel.SiteCredentialSpec{}, false, err
	}
	site, ok := state.Sites[siteID]
	if !ok {
		return credmodel.SiteCredentialSpec{}, false, nil
	}
	return credmodel.SiteCredentialSpec{
		ID:            site.ID,
		DeploymentID:  site.DeploymentID,
		Protocol:      valueobject.VPNProtocol(site.Protocol),
		AccessMode:    valueobject.SiteAccessMode(site.AccessMode),
		Prefixes:      slices.Clone(site.Prefixes),
		Enabled:       site.Enabled,
		Deleted:       site.Deleted,
		TunnelAddress: site.TunnelAddress,
		MappingPort:   site.MappingPort,
		HasWireGuard:  state.WireGuard != nil,
	}, true, nil
}

func (r *DeviceReadRepositoryAdapter) ListActiveSiteDeviceIDs(ctx context.Context, siteID string) ([]string, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, d := range state.Devices {
		if d.SiteID == siteID && !d.Revoked {
			ids = append(ids, d.ID)
		}
	}
	return ids, nil
}

func (r *DeviceReadRepositoryAdapter) FindPublishedSiteDevice(ctx context.Context, siteID, deviceID string) (credmodel.SiteDeviceBinding, bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return credmodel.SiteDeviceBinding{}, false, err
	}
	for _, d := range state.Devices {
		if d.ID == deviceID && d.SiteID == siteID && d.Enabled && !d.Revoked && !d.Pending {
			return credmodel.SiteDeviceBinding{
				DeviceID:      d.ID,
				TunnelAddress: d.TunnelIP.String(),
				PublicKey:     d.PublicKey,
				Active:        true,
			}, true, nil
		}
	}
	return credmodel.SiteDeviceBinding{}, false, nil
}
