package service

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"strings"

	crederr "github.com/goairix/openvpn/internal/domain/credential/errors"
	credmodel "github.com/goairix/openvpn/internal/domain/credential/model"
	credport "github.com/goairix/openvpn/internal/domain/credential/port"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// SiteCredentialService orchestrates dedicated site credential issuance, Windows bundle creation,
// profile revocation, and deleted-site cleanup.
type SiteCredentialService struct {
	backend credport.CredentialBackend
	repo    credport.DeviceReadRepository
	bundles credport.WindowsBundleBuilder
}

// NewSiteCredentialService constructs a SiteCredentialService.
func NewSiteCredentialService(
	backend credport.CredentialBackend,
	repo credport.DeviceReadRepository,
	bundles credport.WindowsBundleBuilder,
) *SiteCredentialService {
	return &SiteCredentialService{
		backend: backend,
		repo:    repo,
		bundles: bundles,
	}
}

// IssueSiteProfile issues or downloads a dedicated site's OpenVPN/WireGuard profile or Windows ZIP bundle.
func (s *SiteCredentialService) IssueSiteProfile(
	ctx context.Context,
	actorID string,
	siteID string,
	format string,
	lanAddress string,
) (credmodel.SiteProfilePayload, error) {
	var bundleCfg *credmodel.WindowsBundleConfig
	var requestedSpec credmodel.SiteCredentialSpec

	if format != "" {
		if format != "windows" {
			return credmodel.SiteProfilePayload{}, sharederr.ErrValidation.WithMessage("不支持的下载格式")
		}
		spec, ok, err := s.repo.ReadSiteSpec(ctx, siteID)
		if err != nil {
			return credmodel.SiteProfilePayload{}, err
		}
		requestedSpec = spec
		if !ok || !validateWindowsLanAddress(spec, lanAddress) {
			return credmodel.SiteProfilePayload{}, sharederr.ErrValidation.WithMessage("请选择已启用的 WireGuard 节点，并填写其承载网段内的 Windows 内网 IPv4 地址")
		}
		bundleCfg = &credmodel.WindowsBundleConfig{
			SiteID:       spec.ID,
			DeploymentID: spec.DeploymentID,
			AccessMode:   string(spec.AccessMode.Effective()),
			LanAddress:   lanAddress,
		}
	}

	if s.backend == nil {
		return credmodel.SiteProfilePayload{}, crederr.ErrGatewayUnconfigured
	}
	delivery, err := s.backend.DownloadSiteProfile(ctx, actorID, siteID)
	if err != nil {
		return credmodel.SiteProfilePayload{}, wrapCredentialErr(err)
	}
	if err := s.repo.RecordAudit(ctx, actorID, "site.profile.download "+siteID); err != nil {
		return credmodel.SiteProfilePayload{}, err
	}

	if bundleCfg != nil {
		latestSpec, ok, err := s.repo.ReadSiteSpec(ctx, siteID)
		if err != nil {
			return credmodel.SiteProfilePayload{}, err
		}
		if !ok || !reflect.DeepEqual(latestSpec, requestedSpec) {
			return credmodel.SiteProfilePayload{}, crederr.ErrCredentialConflict.WithMessage("节点配置已变更，请重新下载")
		}
		binding, found, err := s.repo.FindPublishedSiteDevice(ctx, siteID, delivery.DeviceID)
		if err != nil {
			return credmodel.SiteProfilePayload{}, err
		}
		if !found || binding.TunnelAddress == "" {
			return credmodel.SiteProfilePayload{}, crederr.ErrCredentialConflict.WithMessage("节点凭证已变更，请重新下载")
		}
		bundleCfg.TunnelAddress = binding.TunnelAddress
		bundleCfg.PublicKey = binding.PublicKey
		if s.bundles == nil {
			return credmodel.SiteProfilePayload{}, sharederr.ErrInternal.WithMessage("无法生成 Windows 部署包")
		}
		zipBytes, err := s.bundles.Build(delivery.Profile, *bundleCfg)
		if err != nil {
			return credmodel.SiteProfilePayload{}, sharederr.ErrInternal.WithMessageWrap("无法生成 Windows 部署包", err)
		}
		return credmodel.SiteProfilePayload{
			Filename:    fmt.Sprintf("%s-windows.zip", bundleCfg.DeploymentID),
			ContentType: "application/zip",
			Data:        zipBytes,
		}, nil
	}

	spec, _, err := s.repo.ReadSiteSpec(ctx, siteID)
	if err != nil {
		return credmodel.SiteProfilePayload{}, err
	}
	if !valueobject.ValidDeploymentID(spec.DeploymentID) {
		return credmodel.SiteProfilePayload{}, crederr.ErrCredentialConflict.WithMessage("节点部署标识未初始化，请重新保存节点")
	}
	if delivery.Protocol.Effective() == valueobject.ProtocolWireGuard {
		return credmodel.SiteProfilePayload{
			Filename:    fmt.Sprintf("%s.conf", spec.DeploymentID),
			ContentType: "text/plain; charset=utf-8",
			Data:        []byte(delivery.Profile),
		}, nil
	}
	return credmodel.SiteProfilePayload{
		Filename:    fmt.Sprintf("%s.ovpn", spec.DeploymentID),
		ContentType: "application/x-openvpn-profile",
		Data:        []byte(delivery.Profile),
	}, nil
}

// RevokeSiteProfile revokes all active credentials for siteID and records an audit event.
func (s *SiteCredentialService) RevokeSiteProfile(ctx context.Context, actorID, siteID string) error {
	spec, ok, err := s.repo.ReadSiteSpec(ctx, siteID)
	if err != nil {
		return err
	}
	if !ok || spec.Deleted {
		return crederr.ErrDeviceNotFound.WithMessage("节点不存在")
	}
	if err := s.repo.RecordAudit(ctx, actorID, "site.profile.revoke "+spec.ID); err != nil {
		return err
	}
	ids, err := s.repo.ListActiveSiteDeviceIDs(ctx, siteID)
	if err != nil {
		return err
	}
	if len(ids) > 0 && s.backend == nil {
		return crederr.ErrGatewayUnconfigured
	}
	for _, id := range ids {
		if err := s.backend.Revoke(ctx, id, actorID); err != nil {
			return wrapCredentialErr(err)
		}
	}
	return nil
}

// CleanupDeletedSite revokes remaining devices and releases the reserved tunnel/mapping resources for a deleted site.
func (s *SiteCredentialService) CleanupDeletedSite(ctx context.Context, actorID, siteID string) error {
	spec, _, err := s.repo.ReadSiteSpec(ctx, siteID)
	if err != nil {
		return err
	}
	ids, err := s.repo.ListActiveSiteDeviceIDs(ctx, siteID)
	if err != nil {
		return err
	}
	if !spec.TunnelAddress.IsValid() && len(ids) == 0 {
		return nil
	}
	if s.backend == nil {
		return sharederr.ErrUnavailable.WithMessage("节点凭证服务不可用，删除清理待重试")
	}
	for _, id := range ids {
		if err := s.backend.Revoke(ctx, id, actorID); err != nil {
			return wrapCredentialErr(err)
		}
	}
	if err := s.backend.ReleaseDeletedSiteAddress(ctx, actorID, siteID); err != nil {
		return wrapCredentialErr(err)
	}
	return nil
}

func validateWindowsLanAddress(spec credmodel.SiteCredentialSpec, lanAddress string) bool {
	if !spec.Enabled || spec.Deleted || spec.Protocol.Effective() != valueobject.ProtocolWireGuard || !spec.HasWireGuard {
		return false
	}
	if spec.AccessMode == valueobject.SiteAccessTunnel {
		return strings.TrimSpace(lanAddress) == ""
	}
	ip, err := netip.ParseAddr(lanAddress)
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
		return false
	}
	for _, prefix := range spec.Prefixes {
		if !prefix.Contains(ip) {
			continue
		}
		raw := ip.As4()
		n := uint32(raw[0])<<24 | uint32(raw[1])<<16 | uint32(raw[2])<<8 | uint32(raw[3])
		mask := uint32(0xffffffff) >> prefix.Bits()
		if prefix.Bits() >= 31 || (ip != prefix.Masked().Addr() && n&mask != mask) {
			return true
		}
	}
	return false
}
