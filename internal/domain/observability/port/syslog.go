package port

import (
	"context"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

// SyslogSink defines the asynchronous RFC 5424 SIEM transport contract.
type SyslogSink interface {
	Configure(cfg obsmodel.SyslogConfig)
	Enqueue(ev obsmodel.SyslogEvent)
	SendSync(ctx context.Context, cfg obsmodel.SyslogConfig, ev obsmodel.SyslogEvent) (time.Duration, error)
	Stats() obsmodel.SyslogStats
}
