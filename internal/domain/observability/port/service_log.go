package port

import (
	"context"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

// ServiceLogReader retrieves bounded, redacted runtime logs for allowlisted platform services.
type ServiceLogReader interface {
	ReadServiceLogs(ctx context.Context, query obsmodel.ServiceLogQuery) (obsmodel.ServiceLogsResult, error)
}
