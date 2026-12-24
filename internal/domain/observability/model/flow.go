package model

import (
	"fmt"
	"strings"
	"time"

	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

const (
	FlowAuditModeOff  = "off"
	FlowAuditModeDeny = "deny"
	FlowAuditModeAll  = "all"

	DefaultFlowRetentionDays = 30
)

// FlowAuditConfig governs gateway NFLOG connection-level logging and SQL retention.
type FlowAuditConfig struct {
	Mode          string
	RetentionDays int
}

// NormalizeAndValidate validates mode and retention bounds.
func (c *FlowAuditConfig) NormalizeAndValidate() error {
	c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	if c.Mode == "" {
		c.Mode = FlowAuditModeOff
	}
	switch c.Mode {
	case FlowAuditModeOff, FlowAuditModeDeny, FlowAuditModeAll:
	default:
		return sharederr.ErrValidation.WithMessage(fmt.Sprintf("不支持的流量审计模式 %q（可选 off / deny / all）", c.Mode))
	}
	if c.RetentionDays == 0 {
		c.RetentionDays = DefaultFlowRetentionDays
	}
	if c.RetentionDays < 1 || c.RetentionDays > 365 {
		return sharederr.ErrValidation.WithMessage("流量日志保留天数须在 1–365 天之间")
	}
	return nil
}

// GatewayFlowEvent represents a raw aggregated flow bucket pulled from a gateway node.
type GatewayFlowEvent struct {
	Seq         uint64
	BucketStart time.Time
	Action      string
	Protocol    string
	SrcIP       string
	DstIP       string
	DstPort     uint16
	Hits        uint32
	FirstSeen   time.Time
	LastSeen    time.Time
}

// FlowLogRecord is one enriched L3/L4 connection audit row persisted in SQL.
type FlowLogRecord struct {
	ID          int64
	GatewayID   string
	BucketStart time.Time
	Action      string
	Protocol    string
	SrcTunnelIP string
	DstIP       string
	DstPort     uint16
	DeviceID    string
	UserID      string
	Username    string
	DeviceName  string
	Hits        uint32
	FirstSeen   time.Time
	LastSeen    time.Time
}

// FlowDeviceOwner holds user/device metadata resolved from a tunnel IP.
type FlowDeviceOwner struct {
	DeviceID   string
	UserID     string
	Username   string
	DeviceName string
	IsSite     bool
}

// FlowLogFilter filters paginated flow log queries and CSV exports.
type FlowLogFilter struct {
	Action   string
	Protocol string
	UserID   string
	DstIP    string
	From     time.Time
	To       time.Time
	Page     int
	PageSize int
}

// FlowLogPage is a paginated flow log query response.
type FlowLogPage struct {
	Items    []FlowLogRecord
	Total    int
	Page     int
	PageSize int
}
