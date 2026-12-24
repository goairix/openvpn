package repository

import (
	"context"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

// SyslogRepository reads and persists Syslog SIEM forwarding settings.
type SyslogRepository interface {
	ReadSyslogConfig(ctx context.Context) (obsmodel.SyslogConfig, error)
	SaveSyslogConfig(ctx context.Context, cfg obsmodel.SyslogConfig) error
}
