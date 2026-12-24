package service

import (
	"context"
	"fmt"
	"strings"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// RoutingService manages controlled Exit Node policies and explicit Site-to-Site routing policies.
type RoutingService struct {
	configs netrepo.NetworkConfigRepository
	sites   netrepo.SiteRepository
	uow     sharedport.PolicyUnitOfWork
	ids     sharedport.IDGenerator
}

// NewRoutingService constructs a RoutingService.
func NewRoutingService(
	configs netrepo.NetworkConfigRepository,
	sites netrepo.SiteRepository,
	uow sharedport.PolicyUnitOfWork,
	ids sharedport.IDGenerator,
) *RoutingService {
	return &RoutingService{configs: configs, sites: sites, uow: uow, ids: ids}
}

// ReadExitNode returns the current Exit Node configuration.
func (s *RoutingService) ReadExitNode(ctx context.Context) (netmodel.ExitNodeConfig, error) {
	return s.configs.ReadExitNode(ctx)
}

// SaveExitNode atomically updates Exit Node allowlists inside a policy transaction.
func (s *RoutingService) SaveExitNode(ctx context.Context, actorID string, cfg netmodel.ExitNodeConfig) (netmodel.ExitNodeConfig, error) {
	cfg.Normalize()
	action := fmt.Sprintf("exit_node.configure enabled=%t users=%d depts=%d groups=%d",
		cfg.Enabled, len(cfg.AllowedUsers), len(cfg.AllowedDepartments), len(cfg.AllowedGroups))
	err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		return s.configs.SaveExitNode(txCtx, cfg)
	})
	if err != nil {
		return netmodel.ExitNodeConfig{}, wrapNetworkTxError(err)
	}
	return cfg, nil
}

// ListSiteRoutes lists all configured Site-to-Site forwarding policies.
func (s *RoutingService) ListSiteRoutes(ctx context.Context) ([]netmodel.SiteRoute, error) {
	return s.configs.ListSiteRoutes(ctx)
}

// SaveSiteRoute validates both endpoint sites and persists a Site-to-Site forwarding policy.
func (s *RoutingService) SaveSiteRoute(ctx context.Context, actorID string, route netmodel.SiteRoute) (netmodel.SiteRoute, error) {
	if err := route.NormalizeAndValidate(); err != nil {
		return netmodel.SiteRoute{}, err
	}
	var saved netmodel.SiteRoute
	err := s.uow.WithinPolicyTx(ctx, actorID, "site_route.save", func(txCtx context.Context) error {
		allowed, err := s.configs.CanManageModule(txCtx, actorID, "sites")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		src, ok1, err := s.sites.FindSite(txCtx, route.SourceSiteID)
		if err != nil {
			return err
		}
		if !ok1 || src.Deleted {
			return sharederr.ErrNotFound.WithMessage("未找到源接入节点")
		}
		dst, ok2, err := s.sites.FindSite(txCtx, route.DestSiteID)
		if err != nil {
			return err
		}
		if !ok2 || dst.Deleted {
			return sharederr.ErrNotFound.WithMessage("未找到目标接入节点")
		}
		if src.AccessMode == netmodel.SiteAccessTunnel || dst.AccessMode == netmodel.SiteAccessTunnel {
			return neterr.ErrInvalidSite.WithMessage("仅支持内网资源访问模式的接入节点配置 Site-to-Site 互联")
		}
		if route.ID == "" {
			hexID, err := s.ids.NewHex(8)
			if err != nil {
				return err
			}
			route.ID = "s2s-" + hexID
		}
		saved = route
		return s.configs.SaveSiteRoute(txCtx, route)
	})
	if err != nil {
		return netmodel.SiteRoute{}, wrapNetworkTxError(err)
	}
	return saved, nil
}

// DeleteSiteRoute removes a Site-to-Site forwarding policy inside a policy transaction.
func (s *RoutingService) DeleteSiteRoute(ctx context.Context, actorID, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return sharederr.ErrValidation.WithMessage("缺少策略 ID")
	}
	err := s.uow.WithinPolicyTx(ctx, actorID, "site_route.delete id="+id, func(txCtx context.Context) error {
		allowed, err := s.configs.CanManageModule(txCtx, actorID, "sites")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		return s.configs.DeleteSiteRoute(txCtx, id)
	})
	return wrapNetworkTxError(err)
}
