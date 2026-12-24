package observability

import (
	"context"
	"errors"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// AlertConfigRepository implements domain/observability/repository.AlertConfigRepository over PolicyCommitter.
type AlertConfigRepository struct {
	committer *uow.PolicyCommitter
}

var _ obsrepo.AlertConfigRepository = (*AlertConfigRepository)(nil)

// NewAlertConfigRepository creates an AlertConfigRepository backed by committer.
func NewAlertConfigRepository(committer *uow.PolicyCommitter) *AlertConfigRepository {
	return &AlertConfigRepository{committer: committer}
}

func (r *AlertConfigRepository) List(ctx context.Context) ([]obsmodel.AlertWebhook, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]obsmodel.AlertWebhook, len(state.Alerts))
	for i, item := range state.Alerts {
		events := make([]obsmodel.AlertEvent, len(item.Events))
		for j, ev := range item.Events {
			events[j] = obsmodel.AlertEvent(ev)
		}
		out[i] = obsmodel.AlertWebhook{
			ID:              item.ID,
			Name:            item.Name,
			URL:             item.URL,
			Format:          item.Format,
			EncryptedSecret: item.EncryptedSecret,
			Events:          events,
			Enabled:         item.Enabled,
		}
	}
	return out, nil
}

func (r *AlertConfigRepository) SaveAll(ctx context.Context, webhooks []obsmodel.AlertWebhook) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("AlertConfigRepository.SaveAll must be called inside WithinPolicyTx")
	}
	next := make([]domain.AlertWebhook, len(webhooks))
	for i, item := range webhooks {
		events := make([]domain.AlertEvent, len(item.Events))
		for j, ev := range item.Events {
			events[j] = domain.AlertEvent(ev)
		}
		next[i] = domain.AlertWebhook{
			ID:              item.ID,
			Name:            item.Name,
			URL:             item.URL,
			Format:          item.Format,
			EncryptedSecret: item.EncryptedSecret,
			Events:          events,
			Enabled:         item.Enabled,
		}
	}
	state.Alerts = next
	return nil
}
