// Package observability provides infrastructure adapters for webhook alert delivery.
package observability

import (
	"context"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsport "github.com/goairix/openvpn/internal/domain/observability/port"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/notify"
)

// WebhookDispatcherAdapter adapts *notify.Dispatcher to domain/observability/port.AlertDispatcher.
type WebhookDispatcherAdapter struct {
	dispatcher *notify.Dispatcher
}

var _ obsport.AlertDispatcher = (*WebhookDispatcherAdapter)(nil)

// NewWebhookDispatcherAdapter wraps dispatcher (creating a default SSRF-guarded dispatcher if nil).
func NewWebhookDispatcherAdapter(dispatcher *notify.Dispatcher) *WebhookDispatcherAdapter {
	if dispatcher == nil {
		dispatcher = notify.NewDispatcher(auth.NetGuardOptions{AllowPrivate: true})
	}
	return &WebhookDispatcherAdapter{dispatcher: dispatcher}
}

func (a *WebhookDispatcherAdapter) ValidateURL(targetURL string) error {
	_, err := auth.ValidateOutboundURLWithOptions(targetURL, a.dispatcher.NetOpts)
	return err
}

func (a *WebhookDispatcherAdapter) Enqueue(targets []obsmodel.AlertTarget, msg obsmodel.AlertMessage) {
	nt := make([]notify.Target, len(targets))
	for i, t := range targets {
		nt[i] = notify.Target{
			ID:     t.ID,
			Name:   t.Name,
			URL:    t.URL,
			Format: t.Format,
			Secret: t.Secret,
		}
	}
	a.dispatcher.Enqueue(nt, notify.Message{
		Event:       domain.AlertEvent(msg.Event),
		Title:       msg.Title,
		Body:        msg.Body,
		Fingerprint: msg.Fingerprint,
		At:          msg.At,
	})
}

func (a *WebhookDispatcherAdapter) SendSync(
	ctx context.Context,
	target obsmodel.AlertTarget,
	msg obsmodel.AlertMessage,
) (int, time.Duration, error) {
	return a.dispatcher.SendSync(ctx, notify.Target{
		ID:     target.ID,
		Name:   target.Name,
		URL:    target.URL,
		Format: target.Format,
		Secret: target.Secret,
	}, notify.Message{
		Event:       domain.AlertEvent(msg.Event),
		Title:       msg.Title,
		Body:        msg.Body,
		Fingerprint: msg.Fingerprint,
		At:          msg.At,
	})
}
