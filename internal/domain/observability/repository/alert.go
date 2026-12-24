package repository

import (
	"context"

	"github.com/goairix/openvpn/internal/domain/observability/model"
)

// AlertConfigRepository persists configured outbound alert webhooks.
type AlertConfigRepository interface {
	List(ctx context.Context) ([]model.AlertWebhook, error)
	SaveAll(ctx context.Context, webhooks []model.AlertWebhook) error
}
