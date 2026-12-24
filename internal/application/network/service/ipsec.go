package service

import (
	"context"
	"net/netip"
	"time"

	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	accesssvc "github.com/goairix/openvpn/internal/domain/access/service"
	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// IPsecProfileExporter requests an Apple .mobileconfig or Windows .ps1 profile from the gateway or fallback renderer.
type IPsecProfileExporter interface {
	ExportProfile(ctx context.Context, cfg netmodel.IPsecConfig, username, format string, routes []netip.Prefix) (string, error)
}

// IPsecService manages native IPsec/IKEv2 gateway configuration and OS-native client profile exports.
type IPsecService struct {
	repo     netrepo.NetworkConfigRepository
	grants   accessrepo.GrantRepository
	uow      sharedport.PolicyUnitOfWork
	exporter IPsecProfileExporter
}

// NewIPsecService constructs an IPsecService.
func NewIPsecService(
	repo netrepo.NetworkConfigRepository,
	grants accessrepo.GrantRepository,
	uow sharedport.PolicyUnitOfWork,
	exporter IPsecProfileExporter,
) *IPsecService {
	return &IPsecService{repo: repo, grants: grants, uow: uow, exporter: exporter}
}

// Read returns the current IPsec/IKEv2 configuration with defaults populated.
func (s *IPsecService) Read(ctx context.Context) (netmodel.IPsecConfig, error) {
	cfg, err := s.repo.ReadIPsec(ctx)
	if err != nil {
		return netmodel.IPsecConfig{}, err
	}
	if cfg == nil {
		def := netmodel.IPsecConfig{}
		def.Normalize()
		return def, nil
	}
	return *cfg, nil
}

// Save validates and atomically persists IPsec/IKEv2 settings, ensuring tunnel pool disjointness.
func (s *IPsecService) Save(ctx context.Context, actorID string, cfg netmodel.IPsecConfig) (netmodel.IPsecConfig, error) {
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return netmodel.IPsecConfig{}, err
	}
	err := s.uow.WithinPolicyTx(ctx, actorID, "ipsec.configure", func(txCtx context.Context) error {
		allowed, err := s.repo.CanManageModule(txCtx, actorID, "vpn")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		if cfg.TunnelNetwork.IsValid() {
			if ovpn, err := s.repo.ReadOpenVPN(txCtx); err == nil && ovpn != nil && ovpn.TunnelNetwork.IsValid() && cfg.TunnelNetwork.Overlaps(ovpn.TunnelNetwork) {
				return neterr.ErrTopologyConflict.WithMessage("IPsec 隧道地址池不得与 OpenVPN 地址池重叠")
			}
			if wg, err := s.repo.ReadWireGuard(txCtx); err == nil && wg != nil && wg.TunnelNetwork.IsValid() && cfg.TunnelNetwork.Overlaps(wg.TunnelNetwork) {
				return neterr.ErrTopologyConflict.WithMessage("IPsec 隧道地址池不得与 WireGuard 地址池重叠")
			}
		}
		return s.repo.SaveIPsec(txCtx, &cfg)
	})
	if err != nil {
		return netmodel.IPsecConfig{}, wrapNetworkTxError(err)
	}
	return cfg, nil
}

// ExportProfile generates a native Apple .mobileconfig or Windows .ps1 profile containing userID's authorized routes.
func (s *IPsecService) ExportProfile(ctx context.Context, userID, username, format string) (string, error) {
	cfg, err := s.repo.ReadIPsec(ctx)
	if err != nil {
		return "", err
	}
	if cfg == nil || !cfg.Enabled {
		return "", sharederr.ErrValidation.WithMessage("原生 IPsec / IKEv2 网关尚未启用")
	}
	var routes []netip.Prefix
	if s.grants != nil {
		simCtx, err := s.grants.LoadSimulationContext(ctx)
		if err != nil {
			return "", err
		}
		for _, u := range simCtx.Users {
			if u.ID == userID {
				routes, err = accesssvc.UserReadyDestinations(simCtx, u, time.Now().UTC())
				if err != nil {
					return "", err
				}
				break
			}
		}
	}
	if len(routes) == 0 {
		return "", sharederr.ErrForbidden.WithMessage("当前账号暂无已授权的内网资源，无法导出 IPsec 配置")
	}
	if s.exporter == nil {
		return "", sharederr.ErrUnavailable.WithMessage("IPsec 配置导出器未配置")
	}
	return s.exporter.ExportProfile(ctx, *cfg, username, format, routes)
}
