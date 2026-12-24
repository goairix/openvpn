package observability

import (
	"context"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// SessionHistoryRepository adapts domain.SessionHistoryStore to domain/observability/repository.SessionHistoryRepository.
type SessionHistoryRepository struct {
	store domain.SessionHistoryStore
}

var _ obsrepo.SessionHistoryRepository = (*SessionHistoryRepository)(nil)

// NewSessionHistoryRepository wraps a domain.SessionHistoryStore (nil-safe).
func NewSessionHistoryRepository(store domain.SessionHistoryStore) *SessionHistoryRepository {
	if store == nil {
		return nil
	}
	return &SessionHistoryRepository{store: store}
}

func (r *SessionHistoryRepository) Upsert(ctx context.Context, record obsmodel.SessionHistoryRecord) error {
	return r.store.UpsertSessionHistory(ctx, domain.SessionHistoryRecord{
		ID:              record.ID,
		SessionKey:      record.SessionKey,
		Protocol:        domain.VPNProtocol(record.Protocol),
		DeviceID:        record.DeviceID,
		UserID:          record.UserID,
		Username:        record.Username,
		DeviceName:      record.DeviceName,
		TunnelIP:        record.TunnelIP,
		RemoteAddr:      record.RemoteAddr,
		ConnectedAt:     record.ConnectedAt,
		LastSeenAt:      record.LastSeenAt,
		DisconnectedAt:  record.DisconnectedAt,
		DurationSeconds: record.DurationSeconds,
		BytesRx:         record.BytesRx,
		BytesTx:         record.BytesTx,
	})
}

func (r *SessionHistoryRepository) Close(
	ctx context.Context,
	sessionKey string,
	disconnectedAt time.Time,
	durationSeconds int64,
	bytesRx, bytesTx uint64,
) error {
	return r.store.CloseSessionHistory(ctx, sessionKey, disconnectedAt, durationSeconds, bytesRx, bytesTx)
}

func (r *SessionHistoryRepository) CloseStaleOpen(
	ctx context.Context,
	protocol valueobject.VPNProtocol,
	activeKeys []string,
) error {
	return r.store.CloseStaleOpenSessions(ctx, domain.VPNProtocol(protocol), activeKeys)
}

func (r *SessionHistoryRepository) Query(
	ctx context.Context,
	filter obsmodel.SessionHistoryFilter,
) ([]obsmodel.SessionHistoryRecord, int, error) {
	items, total, err := r.store.QuerySessionHistory(ctx, domain.SessionHistoryFilter{
		Protocol: filter.Protocol,
		UserID:   filter.UserID,
		From:     filter.From,
		To:       filter.To,
		Limit:    filter.Limit,
		Offset:   filter.Offset,
	})
	if err != nil {
		return nil, 0, err
	}
	out := make([]obsmodel.SessionHistoryRecord, len(items))
	for i, item := range items {
		out[i] = obsmodel.SessionHistoryRecord{
			ID:              item.ID,
			SessionKey:      item.SessionKey,
			Protocol:        valueobject.VPNProtocol(item.Protocol),
			DeviceID:        item.DeviceID,
			UserID:          item.UserID,
			Username:        item.Username,
			DeviceName:      item.DeviceName,
			TunnelIP:        item.TunnelIP,
			RemoteAddr:      item.RemoteAddr,
			ConnectedAt:     item.ConnectedAt,
			LastSeenAt:      item.LastSeenAt,
			DisconnectedAt:  item.DisconnectedAt,
			DurationSeconds: item.DurationSeconds,
			BytesRx:         item.BytesRx,
			BytesTx:         item.BytesTx,
		}
	}
	return out, total, nil
}

func (r *SessionHistoryRepository) PurgeBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	return r.store.PurgeOldSessionHistory(ctx, cutoff)
}
