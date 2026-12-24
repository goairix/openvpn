// Package service orchestrates OpenVPN, WireGuard, and Site network configuration use cases.
package service

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"reflect"
	"time"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// OpenVPNConfigNormalizer validates and normalizes OpenVPN instance configuration (including Split DNS).
type OpenVPNConfigNormalizer interface {
	NormalizeAndValidate(cfg netmodel.OpenVPNConfig) (netmodel.OpenVPNConfig, error)
}

// OpenVPNRuntimeConfigPort coordinates config barrier, gateway publication, and listener readiness.
type OpenVPNRuntimeConfigPort interface {
	ReadConfig(ctx context.Context) (*netmodel.OpenVPNConfig, error)
	PublishConfig(ctx context.Context, cfg netmodel.OpenVPNConfig) error
	ConfigBarrier(ctx context.Context, paused bool) error
	ConfigReady(ctx context.Context) error
}

// PolicyPublisher publishes the latest desired policy snapshot to the gateway.
type PolicyPublisher interface {
	Publish(ctx context.Context) error
}

// OpenVPNPreviewResponse holds current/candidate configs, optimistic concurrency revision, and redownload flag.
type OpenVPNPreviewResponse struct {
	Current    *netmodel.OpenVPNConfig `json:"Current"`
	Candidate  netmodel.OpenVPNConfig  `json:"Candidate"`
	Revision   string                  `json:"Revision"`
	Redownload bool                    `json:"Redownload"`
}

// OpenVPNConfigService orchestrates OpenVPN configuration preview, barriered publish, and rollback.
type OpenVPNConfigService struct {
	repo       netrepo.NetworkConfigRepository
	uow        sharedport.PolicyUnitOfWork
	normalizer OpenVPNConfigNormalizer
	runtime    OpenVPNRuntimeConfigPort
	publisher  PolicyPublisher
}

// NewOpenVPNConfigService constructs an OpenVPNConfigService.
func NewOpenVPNConfigService(
	repo netrepo.NetworkConfigRepository,
	uow sharedport.PolicyUnitOfWork,
	normalizer OpenVPNConfigNormalizer,
	runtime OpenVPNRuntimeConfigPort,
	publisher PolicyPublisher,
) *OpenVPNConfigService {
	return &OpenVPNConfigService{
		repo:       repo,
		uow:        uow,
		normalizer: normalizer,
		runtime:    runtime,
		publisher:  publisher,
	}
}

// ConfigRevision returns the deterministic SHA-256 hex digest of an OpenVPN configuration snapshot.
func ConfigRevision(cfg *netmodel.OpenVPNConfig) string {
	data, _ := json.Marshal(cfg)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// Preview validates candidate OpenVPN settings against the live gateway config without modifying state.
func (s *OpenVPNConfigService) Preview(ctx context.Context, candidate netmodel.OpenVPNConfig) (OpenVPNPreviewResponse, error) {
	next, err := s.normalizer.NormalizeAndValidate(candidate)
	if err != nil {
		return OpenVPNPreviewResponse{}, neterr.ErrInvalidOpenVPNConfig.WithMessageWrap(err.Error(), err)
	}
	current, err := s.runtime.ReadConfig(ctx)
	if err != nil {
		return OpenVPNPreviewResponse{}, neterr.ErrGatewayUnavailable.WithMessageWrap(err.Error(), err)
	}
	redownload := current != nil && (current.PublicHost != next.PublicHost ||
		current.Port != next.Port ||
		current.EffectiveProtocol() != next.Protocol ||
		current.MTU != next.MTU ||
		current.TLSCryptV2 != next.TLSCryptV2 ||
		!reflect.DeepEqual(current.ExtraRemotes, next.ExtraRemotes))
	return OpenVPNPreviewResponse{
		Current:    current,
		Candidate:  next,
		Revision:   ConfigRevision(current),
		Redownload: redownload,
	}, nil
}

// Save verifies the preview revision, pauses forwarding via ConfigBarrier, applies config, publishes policy,
// and rolls back to previous on failure.
func (s *OpenVPNConfigService) Save(
	ctx context.Context,
	actorID string,
	expectedRevision string,
	candidate netmodel.OpenVPNConfig,
) error {
	next, err := s.normalizer.NormalizeAndValidate(candidate)
	if err != nil {
		return neterr.ErrInvalidOpenVPNConfig.WithMessageWrap(err.Error(), err)
	}
	current, err := s.runtime.ReadConfig(ctx)
	if err != nil {
		return neterr.ErrGatewayUnavailable.WithMessageWrap(err.Error(), err)
	}
	if expectedRevision != ConfigRevision(current) {
		return neterr.ErrConfigRevisionConflict
	}
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 50*time.Second)
	defer cancel()
	if err := s.PublishWithRollback(opCtx, current, next, actorID); err != nil {
		return neterr.ErrConfigPublishFailed.WithMessageWrap(err.Error(), err)
	}
	return nil
}

// PublishWithRollback pauses forwarding via ConfigBarrier, applies next, publishes policy, and rolls back on failure.
func (s *OpenVPNConfigService) PublishWithRollback(
	ctx context.Context,
	previous *netmodel.OpenVPNConfig,
	next netmodel.OpenVPNConfig,
	actorID string,
) error {
	if err := s.runtime.ConfigBarrier(ctx, true); err != nil {
		return fmt.Errorf("暂停 VPN 转发失败: %w", err)
	}
	apply := func(cfg *netmodel.OpenVPNConfig, action string) error {
		stored, err := s.repo.ReadOpenVPN(ctx)
		if err != nil {
			return err
		}
		if reflect.DeepEqual(stored, cfg) {
			err = s.repo.RecordAudit(ctx, actorID, action)
		} else {
			err = s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
				return s.repo.SaveOpenVPN(txCtx, cfg)
			})
		}
		if err != nil {
			return err
		}
		if s.publisher != nil {
			if err := s.publisher.Publish(ctx); err != nil {
				return fmt.Errorf("策略发布失败: %v", err)
			}
		}
		return s.runtime.ConfigBarrier(ctx, false)
	}

	err := s.runtime.PublishConfig(ctx, next)
	if err == nil {
		if err = apply(&next, "openvpn.configure"); err == nil {
			return nil
		}
		if pauseErr := s.runtime.ConfigBarrier(ctx, true); pauseErr != nil {
			return fmt.Errorf("发布状态未确认，无法确认 VPN 转发已暂停: %w", stderrors.Join(err, pauseErr))
		}
	} else if previous != nil {
		active, readErr := s.runtime.ReadConfig(ctx)
		if readErr == nil && ConfigRevision(active) == ConfigRevision(previous) && s.runtime.ConfigReady(ctx) == nil {
			if recoveryErr := apply(previous, "openvpn.rollback"); recoveryErr == nil {
				return fmt.Errorf("发布失败，已恢复上一版: %w", err)
			}
		}
	}
	if previous != nil {
		if rollbackErr := s.runtime.PublishConfig(ctx, *previous); rollbackErr == nil {
			if recoveryErr := apply(previous, "openvpn.rollback"); recoveryErr == nil {
				return fmt.Errorf("发布失败，已恢复上一版: %w", err)
			}
		}
	}
	return fmt.Errorf("发布失败，VPN 转发保持暂停，请检查配置后重新发布: %w", err)
}

// SyncFromRuntime reconciles stored OpenVPN config with the actual gateway runtime config if drifted.
func (s *OpenVPNConfigService) SyncFromRuntime(ctx context.Context) error {
	if s.runtime == nil {
		return nil
	}
	actual, err := s.runtime.ReadConfig(ctx)
	if err != nil {
		return fmt.Errorf("read applied OpenVPN config: %w", err)
	}
	stored, err := s.repo.ReadOpenVPN(ctx)
	if err != nil {
		return err
	}
	if reflect.DeepEqual(stored, actual) {
		return nil
	}
	return s.uow.WithinPolicyTx(ctx, "system", "openvpn.reconcile", func(txCtx context.Context) error {
		return s.repo.SaveOpenVPN(txCtx, actual)
	})
}

func wrapNetworkTxError(err error) error {
	if err == nil {
		return nil
	}
	var de *sharederr.DomainError
	if stderrors.As(err, &de) {
		return err
	}
	return sharederr.ErrValidation.WithMessageWrap(err.Error(), err)
}
