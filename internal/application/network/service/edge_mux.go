package service

import (
	"context"
	"fmt"
	"strings"
	"sync"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// EdgeMuxReloadHook is invoked after SNI mux settings or routes commit so local unified 443 listeners hot-reload.
type EdgeMuxReloadHook func(cfg netmodel.SNIMuxConfig, routes []netmodel.TLSPassthroughRoute)

// EdgeMuxService manages port-443 TLS SNI multiplexer configuration and passthrough routes.
type EdgeMuxService struct {
	configs netrepo.NetworkConfigRepository
	uow     sharedport.PolicyUnitOfWork
	ids     sharedport.IDGenerator

	hookMu   sync.RWMutex
	onChange EdgeMuxReloadHook
}

// NewEdgeMuxService constructs an EdgeMuxService.
func NewEdgeMuxService(
	configs netrepo.NetworkConfigRepository,
	uow sharedport.PolicyUnitOfWork,
	ids sharedport.IDGenerator,
) *EdgeMuxService {
	return &EdgeMuxService{configs: configs, uow: uow, ids: ids}
}

// SetReloadHook registers a live reload hook invoked whenever SNI mux config or routes change.
func (s *EdgeMuxService) SetReloadHook(fn EdgeMuxReloadHook) {
	s.hookMu.Lock()
	s.onChange = fn
	s.hookMu.Unlock()
}

func (s *EdgeMuxService) notifyReload(ctx context.Context) {
	s.hookMu.RLock()
	fn := s.onChange
	s.hookMu.RUnlock()
	if fn == nil {
		return
	}
	cfg, err := s.configs.ReadSNIMux(ctx)
	if err != nil {
		return
	}
	routes, err := s.configs.ListSNIRoutes(ctx)
	if err != nil {
		return
	}
	fn(cfg, routes)
}

// ReadConfig returns the current SNI multiplexer configuration.
func (s *EdgeMuxService) ReadConfig(ctx context.Context) (netmodel.SNIMuxConfig, error) {
	return s.configs.ReadSNIMux(ctx)
}

// SaveConfig validates and persists SNI multiplexer settings inside a policy transaction.
func (s *EdgeMuxService) SaveConfig(ctx context.Context, actorID string, cfg netmodel.SNIMuxConfig) (netmodel.SNIMuxConfig, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return netmodel.SNIMuxConfig{}, err
	}
	action := fmt.Sprintf("edge_sni_mux.configure enabled=%t mode=%s timeout=%ds",
		cfg.Enabled, cfg.DeployMode, cfg.HandshakeTimeoutSec)
	err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		allowed, err := s.configs.CanManageModule(txCtx, actorID, "vpn")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		return s.configs.SaveSNIMux(txCtx, cfg)
	})
	if err != nil {
		return netmodel.SNIMuxConfig{}, wrapNetworkTxError(err)
	}
	s.notifyReload(ctx)
	return cfg, nil
}

// ListRoutes lists all configured TLS SNI passthrough routes.
func (s *EdgeMuxService) ListRoutes(ctx context.Context) ([]netmodel.TLSPassthroughRoute, error) {
	return s.configs.ListSNIRoutes(ctx)
}

// SaveRoute validates uniqueness of SNIHost and persists a TLS passthrough route.
func (s *EdgeMuxService) SaveRoute(ctx context.Context, actorID string, route netmodel.TLSPassthroughRoute) (netmodel.TLSPassthroughRoute, error) {
	if err := route.NormalizeAndValidate(); err != nil {
		return netmodel.TLSPassthroughRoute{}, err
	}
	var saved netmodel.TLSPassthroughRoute
	err := s.uow.WithinPolicyTx(ctx, actorID, "edge_sni_route.save host="+route.SNIHost, func(txCtx context.Context) error {
		allowed, err := s.configs.CanManageModule(txCtx, actorID, "vpn")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		existing, err := s.configs.ListSNIRoutes(txCtx)
		if err != nil {
			return err
		}
		for _, item := range existing {
			if item.ID != route.ID && strings.EqualFold(item.SNIHost, route.SNIHost) {
				return sharederr.ErrConflict.WithMessage("已存在相同 SNI 域名的透传路由: " + route.SNIHost)
			}
		}
		if route.ID == "" {
			hexID, err := s.ids.NewHex(6)
			if err != nil {
				return err
			}
			route.ID = "sni-" + hexID
		}
		saved = route
		return s.configs.SaveSNIRoute(txCtx, route)
	})
	if err != nil {
		return netmodel.TLSPassthroughRoute{}, wrapNetworkTxError(err)
	}
	s.notifyReload(ctx)
	return saved, nil
}

// DeleteRoute removes one SNI passthrough route inside a policy transaction.
func (s *EdgeMuxService) DeleteRoute(ctx context.Context, actorID, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return sharederr.ErrValidation.WithMessage("缺少路由 ID")
	}
	err := s.uow.WithinPolicyTx(ctx, actorID, "edge_sni_route.delete id="+id, func(txCtx context.Context) error {
		allowed, err := s.configs.CanManageModule(txCtx, actorID, "vpn")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		return s.configs.DeleteSNIRoute(txCtx, id)
	})
	if err != nil {
		return wrapNetworkTxError(err)
	}
	s.notifyReload(ctx)
	return nil
}

// TestSNI evaluates how an incoming TLS ClientHello SNI hostname would be routed on port 443.
func (s *EdgeMuxService) TestSNI(ctx context.Context, rawHost string) (netmodel.SNIMuxTestResult, error) {
	host := netmodel.NormalizeSNIHost(rawHost)
	if err := netmodel.ValidateSNIHost(host); err != nil {
		return netmodel.SNIMuxTestResult{}, err
	}
	cfg, err := s.configs.ReadSNIMux(ctx)
	if err != nil {
		return netmodel.SNIMuxTestResult{}, err
	}
	res := netmodel.SNIMuxTestResult{
		SNIHost:        host,
		MuxEnabled:     cfg.Enabled,
		FallbackAction: "管理端 HTTPS / ZTNA（本机默认回退）",
	}
	if !cfg.Enabled {
		return res, nil
	}
	routes, err := s.configs.ListSNIRoutes(ctx)
	if err != nil {
		return netmodel.SNIMuxTestResult{}, err
	}
	for i := range routes {
		if routes[i].Enabled && strings.EqualFold(routes[i].SNIHost, host) {
			cp := routes[i]
			res.Matched = true
			res.Route = &cp
			res.FallbackAction = ""
			return res, nil
		}
	}
	return res, nil
}
