//go:build wireinject

package di

import (
	"context"

	"github.com/google/wire"

	"github.com/goairix/openvpn/internal/di/provider"
)

func initAdminApp(
	ctx context.Context,
	cfg AdminConfig,
	owner *provider.Lifetime,
) (*AdminApp, error) {
	wire.Build(
		InfrastructureSet,
		ModulesSet,
		NewAdminApp,
	)
	return nil, nil
}
