package service

import (
	"context"
	"fmt"
	"sync"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// ManagedProxyReloadHook reconciles live HTTP/SOCKS5 proxy listeners after config changes.
type ManagedProxyReloadHook func(ctx context.Context, cfg netmodel.ManagedProxyConfig) error

// ManagedProxyService manages zero-trust HTTP CONNECT and SOCKS5 proxy configuration.
type ManagedProxyService struct {
	configs netrepo.NetworkConfigRepository
	uow     sharedport.PolicyUnitOfWork

	hookMu   sync.RWMutex
	onChange ManagedProxyReloadHook
}

// NewManagedProxyService constructs a ManagedProxyService.
func NewManagedProxyService(configs netrepo.NetworkConfigRepository, uow sharedport.PolicyUnitOfWork) *ManagedProxyService {
	return &ManagedProxyService{configs: configs, uow: uow}
}

// SetReloadHook registers the live listener reconciler invoked on SaveConfig.
func (s *ManagedProxyService) SetReloadHook(fn ManagedProxyReloadHook) {
	s.hookMu.Lock()
	s.onChange = fn
	s.hookMu.Unlock()
}

// ReadConfig returns the current ManagedProxyConfig.
func (s *ManagedProxyService) ReadConfig(ctx context.Context) (netmodel.ManagedProxyConfig, error) {
	return s.configs.ReadManagedProxy(ctx)
}

// SaveConfig validates, persists, and live-reloads managed proxy listeners.
func (s *ManagedProxyService) SaveConfig(ctx context.Context, actorID string, cfg netmodel.ManagedProxyConfig) (netmodel.ManagedProxyConfig, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return netmodel.ManagedProxyConfig{}, err
	}
	action := fmt.Sprintf("edge_proxy.configure http=%t(%s) socks5=%t(%s) max_conns=%d",
		cfg.HTTPEnabled, cfg.HTTPListenAddr, cfg.SOCKS5Enabled, cfg.SOCKS5ListenAddr, cfg.MaxConnsPerUser)
	err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		allowed, err := s.configs.CanManageModule(txCtx, actorID, "vpn")
		if err != nil {
			return err
		}
		if !allowed {
			return neterr.ErrForbidden
		}
		return s.configs.SaveManagedProxy(txCtx, cfg)
	})
	if err != nil {
		return netmodel.ManagedProxyConfig{}, wrapNetworkTxError(err)
	}
	s.hookMu.RLock()
	fn := s.onChange
	s.hookMu.RUnlock()
	if fn != nil {
		if reloadErr := fn(ctx, cfg); reloadErr != nil {
			return cfg, reloadErr
		}
	}
	return cfg, nil
}

// PersonalInfo returns sanitized managed proxy endpoints for the personal portal scoped to userID.
func (s *ManagedProxyService) PersonalInfo(ctx context.Context, userID string) (netmodel.PersonalProxyInfo, error) {
	cfg, err := s.configs.ReadManagedProxy(ctx)
	if err != nil {
		return netmodel.PersonalProxyInfo{}, err
	}
	hasExit, _ := s.configs.CanUserUseExitNode(ctx, userID)
	info := netmodel.PersonalProxyInfo{
		HTTPEnabled:        cfg.HTTPEnabled,
		SOCKS5Enabled:      cfg.SOCKS5Enabled,
		AllowPersonalToken: cfg.AllowPersonalToken,
		MaxConnsPerUser:    cfg.MaxConnsPerUser,
		HasExitAccess:      hasExit,
	}
	if cfg.HTTPEnabled {
		info.HTTPListenAddr = cfg.HTTPListenAddr
	}
	if cfg.SOCKS5Enabled {
		info.SOCKS5ListenAddr = cfg.SOCKS5ListenAddr
	}
	return info, nil
}
