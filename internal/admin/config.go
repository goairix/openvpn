package admin

import (
	"context"
	"net/http"

	"github.com/goairix/openvpn/internal/domain"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/network"
)

type adminOpenVPNRuntimeBridge struct {
	options Options
}

func (b adminOpenVPNRuntimeBridge) ReadConfig(ctx context.Context) (*netmodel.OpenVPNConfig, error) {
	cfg, err := b.options.ReadConfig(ctx)
	if err != nil || cfg == nil {
		return nil, err
	}
	converted := netadapter.FromDomainOpenVPNConfig(*cfg)
	return &converted, nil
}

func (b adminOpenVPNRuntimeBridge) PublishConfig(ctx context.Context, cfg netmodel.OpenVPNConfig) error {
	return b.options.PublishConfig(ctx, netadapter.ToDomainOpenVPNConfig(cfg))
}

func (b adminOpenVPNRuntimeBridge) ConfigBarrier(ctx context.Context, paused bool) error {
	return b.options.ConfigBarrier(ctx, paused)
}

func (b adminOpenVPNRuntimeBridge) ConfigReady(ctx context.Context) error {
	return b.options.ConfigReady(ctx)
}

func (a *app) previewConfig(w http.ResponseWriter, r *http.Request) {
	a.openVPNHandler.Preview(w, r)
}

func (a *app) config(w http.ResponseWriter, r *http.Request) {
	a.openVPNHandler.Save(w, r, principal(r).ID)
}

func (a *app) publishConfig(ctx context.Context, previous *domain.Config, next domain.Config, actor string) error {
	var prev *netmodel.OpenVPNConfig
	if previous != nil {
		c := netadapter.FromDomainOpenVPNConfig(*previous)
		prev = &c
	}
	return a.openVPNService.PublishWithRollback(ctx, prev, netadapter.FromDomainOpenVPNConfig(next), actor)
}
