package service

import (
	"context"
	"strings"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// WireGuardPSKRotator requests gateway-side rotation of per-peer WireGuard PresharedKeys.
type WireGuardPSKRotator interface {
	RotatePSK(ctx context.Context, deviceID string) error
}

// WireGuardConfigService orchestrates WireGuard instance configuration reads and atomic updates.
type WireGuardConfigService struct {
	repo    netrepo.NetworkConfigRepository
	uow     sharedport.PolicyUnitOfWork
	rotator WireGuardPSKRotator
}

// NewWireGuardConfigService constructs a WireGuardConfigService.
func NewWireGuardConfigService(
	repo netrepo.NetworkConfigRepository,
	uow sharedport.PolicyUnitOfWork,
	rotator WireGuardPSKRotator,
) *WireGuardConfigService {
	return &WireGuardConfigService{
		repo:    repo,
		uow:     uow,
		rotator: rotator,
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
	if cfg.WSTunnelEnabled {
		if cfg.WSTunnelPort == 0 {
			cfg.WSTunnelPort = 443
		}
		cfg.WSTunnelPath = strings.TrimSpace(cfg.WSTunnelPath)
		if cfg.WSTunnelPath == "" {
			cfg.WSTunnelPath = "/wg-tunnel"
		}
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
		if current != nil {
			// Preserve server-managed PSK generation unless explicitly advanced by RotatePSK.
			cfg.PSKGeneration = current.PSKGeneration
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

// RotatePSK rotates WireGuard per-peer PresharedKeys on the gateway and bumps PSKGeneration so policy publication applies them.
func (s *WireGuardConfigService) RotatePSK(ctx context.Context, actorID, deviceID string) (uint64, error) {
	deviceID = strings.TrimSpace(deviceID)
	allowed, err := s.repo.CanManageModule(ctx, actorID, "wireguard")
	if err != nil {
		return 0, err
	}
	if !allowed {
		return 0, neterr.ErrForbidden
	}
	cfg, err := s.repo.ReadWireGuard(ctx)
	if err != nil {
		return 0, err
	}
	if cfg == nil || !cfg.Enabled {
		return 0, sharederr.ErrValidation.WithMessage("WireGuard 尚未启用")
	}
	if !cfg.EnablePSK {
		return 0, sharederr.ErrValidation.WithMessage("请先启用抗量子预共享密钥 (PSK)")
	}
	if s.rotator == nil {
		return 0, sharederr.ErrUnavailable.WithMessage("网关 WireGuard 运行时未配置")
	}
	if err := s.rotator.RotatePSK(ctx, deviceID); err != nil {
		return 0, sharederr.ErrUnavailable.WithMessage("网关轮换 WireGuard 预共享密钥失败: " + err.Error())
	}
	var generation uint64
	err = s.uow.WithinPolicyTx(ctx, actorID, "wireguard.psk_rotate", func(txCtx context.Context) error {
		allowed, err := s.repo.CanManageModule(txCtx, actorID, "wireguard")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		cur, err := s.repo.ReadWireGuard(txCtx)
		if err != nil {
			return err
		}
		if cur == nil || !cur.Enabled || !cur.EnablePSK {
			return sharederr.ErrValidation.WithMessage("WireGuard PSK 状态已变更，请重试")
		}
		next := *cur
		next.PSKGeneration++
		generation = next.PSKGeneration
		return s.repo.SaveWireGuard(txCtx, &next)
	})
	return generation, wrapNetworkTxError(err)
}
