package repository

import (
	"context"

	"github.com/goairix/openvpn/internal/domain/access/model"
)

// ZTNARepository persists clientless ZTNA application registrations inside the policy state.
type ZTNARepository interface {
	ListApps(ctx context.Context) ([]model.ZTNAApp, error)
	FindApp(ctx context.Context, id string) (model.ZTNAApp, bool, error)
	SaveApp(ctx context.Context, app model.ZTNAApp) error
	DeleteApp(ctx context.Context, id string) error
	ResourceExists(ctx context.Context, resourceID string) (bool, error)
	CanManageModule(ctx context.Context, actorID, module string) (bool, error)
}
