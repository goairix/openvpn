package service

import (
	"context"

	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	credmodel "github.com/goairix/openvpn/internal/domain/credential/model"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

// PortalAuditReader reads recent formatted audit entries for /api/state.
type PortalAuditReader interface {
	RecentFormatted(ctx context.Context, limit int) ([]obsmodel.FormattedAuditEvent, error)
}

// PortalDirectoryChecker reports whether LDAP directory sync is configured.
type PortalDirectoryChecker interface {
	IsConfigured(ctx context.Context) (bool, error)
}

// PortalPolicyOverviewReader computes the /api/state "Policy" overview payload.
type PortalPolicyOverviewReader interface {
	PolicyOverview(ctx context.Context, superAdmin bool) (map[string]any, error)
}

// PortalDeviceLister lists sanitized user devices for /api/me and /api/users/{id}.
type PortalDeviceLister interface {
	ListUserDevices(ctx context.Context, userID string, includeExpiry bool) (credmodel.UserDevicesSnapshot, error)
}

// PortalViewService assembles module-scoped /api/state, /api/me, and /api/users/{id} responses.
type PortalViewService struct {
	repo      accessrepo.PortalViewRepository
	audit     PortalAuditReader
	directory PortalDirectoryChecker
	policy    PortalPolicyOverviewReader
	devices   PortalDeviceLister
}

// NewPortalViewService constructs a PortalViewService.
func NewPortalViewService(
	repo accessrepo.PortalViewRepository,
	audit PortalAuditReader,
	directory PortalDirectoryChecker,
	policy PortalPolicyOverviewReader,
	devices PortalDeviceLister,
) *PortalViewService {
	return &PortalViewService{
		repo:      repo,
		audit:     audit,
		directory: directory,
		policy:    policy,
		devices:   devices,
	}
}

// ManagementState returns the module-scoped /api/state response for actor.
func (s *PortalViewService) ManagementState(ctx context.Context, actor idmodel.User, canPublish bool) (map[string]any, error) {
	data, err := s.repo.ManagementData(ctx, actor)
	if err != nil {
		return nil, err
	}
	response := map[string]any{"Data": data}
	if actor.Can(idmodel.ModuleAudit) && s.audit != nil {
		entries, err := s.audit.RecentFormatted(ctx, 50)
		if err != nil {
			return nil, err
		}
		response["Audit"] = entries
	}
	if actor.Can(idmodel.ModuleDirectory) && s.directory != nil {
		configured, err := s.directory.IsConfigured(ctx)
		if err != nil {
			return nil, err
		}
		response["DirectoryConfigured"] = configured
	}
	if canPublish && s.policy != nil {
		policyView, err := s.policy.PolicyOverview(ctx, actor.IsSuperAdmin())
		if err != nil {
			return nil, err
		}
		response["Policy"] = policyView
	}
	return response, nil
}

// MyVPN returns the self-service /api/me response for user.
func (s *PortalViewService) MyVPN(ctx context.Context, user idmodel.User) (map[string]any, error) {
	var devices []credmodel.DeviceView
	if s.devices != nil {
		snap, err := s.devices.ListUserDevices(ctx, user.ID, true)
		if err != nil {
			return nil, err
		}
		devices = snap.Devices
	} else {
		devices = []credmodel.DeviceView{}
	}
	return s.repo.MyVPNView(ctx, user, devices)
}

// UserDetail returns the /api/users/{id} response for actor viewing targetUserID.
func (s *PortalViewService) UserDetail(ctx context.Context, actor idmodel.User, targetUserID string) (map[string]any, error) {
	var devices []credmodel.DeviceView
	if s.devices != nil {
		snap, err := s.devices.ListUserDevices(ctx, targetUserID, false)
		if err != nil {
			return nil, err
		}
		devices = snap.Devices
	} else {
		devices = []credmodel.DeviceView{}
	}
	view, found, err := s.repo.UserDetailView(ctx, actor, targetUserID, devices)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, sharederr.ErrNotFound.WithMessage("账号不存在")
	}
	return view, nil
}
