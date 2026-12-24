// Package port defines outbound infrastructure ports for the observability bounded context.
package port

import (
	"context"
	"time"

	"github.com/goairix/openvpn/internal/domain/observability/model"
)

// AlertDispatcher validates outbound webhook URLs and delivers alert messages.
type AlertDispatcher interface {
	ValidateURL(targetURL string) error
	Enqueue(targets []model.AlertTarget, msg model.AlertMessage)
	SendSync(ctx context.Context, target model.AlertTarget, msg model.AlertMessage) (statusCode int, latency time.Duration, err error)
}
