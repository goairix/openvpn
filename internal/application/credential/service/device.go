// Package service orchestrates multi-device OpenVPN/WireGuard credential issuance and revocation use cases.
package service

import (
	"context"
	stderrors "errors"
	"strings"

	crederr "github.com/goairix/openvpn/internal/domain/credential/errors"
	credmodel "github.com/goairix/openvpn/internal/domain/credential/model"
	credport "github.com/goairix/openvpn/internal/domain/credential/port"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// DeviceService coordinates self-service and admin-initiated user VPN credential operations.
type DeviceService struct {
	backend credport.CredentialBackend
	repo    credport.DeviceReadRepository
}

// NewDeviceService constructs a DeviceService. backend may be nil when the gateway credential service is unconfigured.
func NewDeviceService(backend credport.CredentialBackend, repo credport.DeviceReadRepository) *DeviceService {
	return &DeviceService{
		backend: backend,
		repo:    repo,
	}
}

// ListUserDevices returns sanitized active devices and the active per-protocol device cap for userID.
func (s *DeviceService) ListUserDevices(ctx context.Context, userID string, includeExpiry bool) (credmodel.UserDevicesSnapshot, error) {
	return s.repo.ListUserDeviceViews(ctx, userID, includeExpiry)
}

// IssueOrDownloadUserDevice issues a new named device or re-downloads an existing credential for userID.
func (s *DeviceService) IssueOrDownloadUserDevice(
	ctx context.Context,
	userID string,
	protocol valueobject.VPNProtocol,
	deviceID string,
	name string,
	includeDNS bool,
) (credmodel.Delivery, error) {
	if s.backend == nil {
		return credmodel.Delivery{}, crederr.ErrGatewayUnconfigured
	}
	proto := protocol.Effective()
	if !proto.Valid() {
		return credmodel.Delivery{}, crederr.ErrInvalidProtocol
	}
	if proto == valueobject.ProtocolWireGuard {
		delivery, err := s.backend.DownloadWireGuardDevice(ctx, userID, strings.TrimSpace(deviceID), name, includeDNS)
		if err != nil {
			return credmodel.Delivery{}, wrapCredentialErr(err)
		}
		return delivery, nil
	}
	delivery, err := s.backend.DownloadOpenVPNDevice(ctx, userID, strings.TrimSpace(deviceID), name)
	if err != nil {
		return credmodel.Delivery{}, wrapCredentialErr(err)
	}
	if err := s.repo.RecordAudit(ctx, userID, "profile.download "+delivery.DeviceID); err != nil {
		return credmodel.Delivery{}, err
	}
	return delivery, nil
}

// RevokeOwnDevice revokes one active user device after verifying ownership strictly against userID.
func (s *DeviceService) RevokeOwnDevice(ctx context.Context, userID, deviceID string) error {
	if s.backend == nil {
		return crederr.ErrGatewayUnconfigured
	}
	deviceID = strings.TrimSpace(deviceID)
	owned, err := s.repo.UserOwnsActiveDevice(ctx, userID, deviceID)
	if err != nil {
		return err
	}
	if !owned {
		return crederr.ErrDeviceNotFound
	}
	if err := s.backend.Revoke(ctx, deviceID, userID); err != nil {
		return wrapCredentialErr(err)
	}
	return nil
}

// RevokeAllOwnWireGuard revokes every active WireGuard credential belonging to userID.
func (s *DeviceService) RevokeAllOwnWireGuard(ctx context.Context, userID string) error {
	if s.backend == nil {
		return crederr.ErrGatewayUnconfigured.WithMessage("WireGuard 网关未配置")
	}
	ids, err := s.repo.ListActiveUserWireGuardDeviceIDs(ctx, userID)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.backend.Revoke(ctx, id, userID); err != nil {
			return wrapCredentialErr(err)
		}
	}
	return nil
}

// RevokeUserDeviceByAdmin revokes targetUserID's device after verifying actor RBAC and device ownership.
func (s *DeviceService) RevokeUserDeviceByAdmin(ctx context.Context, actorID, targetUserID, deviceID string) error {
	if s.backend == nil {
		return crederr.ErrGatewayUnconfigured
	}
	if err := s.repo.CanAdminManageUser(ctx, actorID, targetUserID); err != nil {
		return err
	}
	deviceID = strings.TrimSpace(deviceID)
	owned, err := s.repo.UserOwnsActiveDevice(ctx, targetUserID, deviceID)
	if err != nil {
		return err
	}
	if !owned {
		return crederr.ErrDeviceNotFound
	}
	if err := s.backend.Revoke(ctx, deviceID, actorID); err != nil {
		return wrapCredentialErr(err)
	}
	return nil
}

func wrapCredentialErr(err error) error {
	if err == nil {
		return nil
	}
	var de *sharederr.DomainError
	if stderrors.As(err, &de) {
		return err
	}
	return crederr.ErrCredentialConflict.WithMessageWrap(err.Error(), err)
}
