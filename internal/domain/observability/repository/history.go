package repository

import (
	"context"
	"time"

	"github.com/goairix/openvpn/internal/domain/observability/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// SessionHistoryRepository persists and queries user VPN session history outside policy snapshots.
type SessionHistoryRepository interface {
	Upsert(ctx context.Context, record model.SessionHistoryRecord) error
	Close(ctx context.Context, sessionKey string, disconnectedAt time.Time, durationSeconds int64, bytesRx, bytesTx uint64) error
	CloseStaleOpen(ctx context.Context, protocol valueobject.VPNProtocol, activeKeys []string) error
	Query(ctx context.Context, filter model.SessionHistoryFilter) ([]model.SessionHistoryRecord, int, error)
	PurgeBefore(ctx context.Context, cutoff time.Time) (int64, error)
}
