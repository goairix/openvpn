package service

import (
	"context"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// WireGuardConfigService orchestrates WireGuard instance configuration reads and atomic updates.
type WireGuardConfigService struct {
	repo netrepo.NetworkConfigRepository
	uow  sharedport.PolicyUnitOfWork
}

// NewWireGuardConfigService constructs a WireGuardConfigService.
func NewWireGuardConfigService(
	repo netrepo.NetworkConfigRepository,
	uow sharedport.PolicyUnitOfWork,
) *WireGuardConfigService {
	return &WireGuardConfigService{
		repo: repo,
		uow:  uow,
	}
}

// Read returns the current WireGuard configuration with effective default MappingPorts populated.
func (s *WireGuardConfigService) Read(ctx context.Context) (*netmodel.WireGuardConfig, error) {
	cfg, err := s.repo.ReadWireGuard(ctx)
	if err != nil || cfg == nil {
		return cfg, err
	}
	out := *cfg
	ports := out.EffectiveMappingPorts()
	out.MappingPorts = &ports
	return &out, nil
}

// Save validates and atomically updates the WireGuard instance configuration, protecting reserved site
// addresses and active credentials against tunnel pool changes.
func (s *WireGuardConfigService) Save(ctx context.Context, actorID string, cfg netmodel.WireGuardConfig) error {
	if cfg.MTU == 0 {
		cfg.MTU = 1420
	}
	cfg.NormalizeSplitDNS()
	err := s.uow.WithinPolicyTx(ctx, actorID, "wireguard.configure", func(txCtx context.Context) error {
		allowed, err := s.repo.CanManageModule(txCtx, actorID, "wireguard")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		current, err := s.repo.ReadWireGuard(txCtx)
		if err != nil {
			return err
		}
		if current != nil && current.TunnelNetwork != cfg.TunnelNetwork {
			hasSiteAddrs, err := s.repo.HasReservedSiteAddresses(txCtx)
			if err != nil {
				return err
			}
			if hasSiteAddrs {
				return neterr.ErrTopologyConflict.WithMessage("请先删除节点并释放预约地址再修改地址池")
			}
			hasWGDevices, err := s.repo.HasUnrevokedWireGuardDevices(txCtx)
			if err != nil {
				return err
			}
			if hasWGDevices {
				return neterr.ErrTopologyConflict.WithMessage("请先吊销 WireGuard 凭证再修改地址池")
			}
		}
		return s.repo.SaveWireGuard(txCtx, &cfg)
	})
	return wrapNetworkTxError(err)
}
