package model

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

const (
	AnomalyRuleInternalScan     = "internal_scan"
	AnomalyRuleImpossibleTravel = "impossible_travel"
	AnomalyRuleOffHoursExfil    = "offhours_exfil"

	AnomalySeverityMedium   = "medium"
	AnomalySeverityHigh     = "high"
	AnomalySeverityCritical = "critical"

	AnomalyStatusOpen          = "open"
	AnomalyStatusAcknowledged  = "acknowledged"
	AnomalyStatusResolved      = "resolved"
	AnomalyStatusFalsePositive = "false_positive"

	AnomalyDedupWindow = 15 * time.Minute
)

// AnomalyPolicy configures rule-based behavioral anomaly detection and optional automatic device isolation.
type AnomalyPolicy struct {
	Enabled             bool
	ScanDenyThreshold   int
	ScanWindowMinutes   int
	TravelWindowMinutes int
	OffHoursEnabled     bool
	OffHoursTimezone    string
	WorkStartHour       int
	WorkEndHour         int
	OffHoursMBThreshold int
	AutoIsolateOnScan   bool
	AutoIsolateOnTravel bool
}

// DefaultAnomalyPolicy returns conservative safe-by-default detection thresholds (disabled until enabled by super-admin).
func DefaultAnomalyPolicy() AnomalyPolicy {
	return AnomalyPolicy{
		Enabled:             false,
		ScanDenyThreshold:   30,
		ScanWindowMinutes:   5,
		TravelWindowMinutes: 60,
		OffHoursEnabled:     false,
		OffHoursTimezone:    "Asia/Shanghai",
		WorkStartHour:       8,
		WorkEndHour:         21,
		OffHoursMBThreshold: 500,
		AutoIsolateOnScan:   false,
		AutoIsolateOnTravel: false,
	}
}

// NormalizeAndValidate fills default values and enforces safe threshold bounds.
func (p *AnomalyPolicy) NormalizeAndValidate() error {
	if p.ScanDenyThreshold == 0 {
		p.ScanDenyThreshold = 30
	}
	if p.ScanDenyThreshold < 5 || p.ScanDenyThreshold > 10000 {
		return sharederr.ErrValidation.WithMessage("端口扫描拒绝阈值须在 5–10000 之间")
	}
	if p.ScanWindowMinutes == 0 {
		p.ScanWindowMinutes = 5
	}
	if p.ScanWindowMinutes < 1 || p.ScanWindowMinutes > 60 {
		return sharederr.ErrValidation.WithMessage("扫描检测时间窗口须在 1–60 分钟之间")
	}
	if p.TravelWindowMinutes == 0 {
		p.TravelWindowMinutes = 60
	}
	if p.TravelWindowMinutes < 5 || p.TravelWindowMinutes > 1440 {
		return sharederr.ErrValidation.WithMessage("不可能旅行时间窗口须在 5–1440 分钟之间")
	}
	p.OffHoursTimezone = strings.TrimSpace(p.OffHoursTimezone)
	if p.OffHoursTimezone == "" {
		p.OffHoursTimezone = "Asia/Shanghai"
	}
	if _, err := time.LoadLocation(p.OffHoursTimezone); err != nil {
		return sharederr.ErrValidation.WithMessage(fmt.Sprintf("无效的时区 %q", p.OffHoursTimezone))
	}
	if p.WorkStartHour < 0 || p.WorkStartHour > 23 || p.WorkEndHour < 0 || p.WorkEndHour > 23 || p.WorkStartHour == p.WorkEndHour {
		return sharederr.ErrValidation.WithMessage("工作时段起止小时须在 0–23 之间且不能相同")
	}
	if p.OffHoursMBThreshold == 0 {
		p.OffHoursMBThreshold = 500
	}
	if p.OffHoursMBThreshold < 10 || p.OffHoursMBThreshold > 100000 {
		return sharederr.ErrValidation.WithMessage("非工作时段流量告警阈值须在 10–100000 MB 之间")
	}
	return nil
}

// SessionObservation supplies normalized live/recent session data into pure anomaly detection rules.
type SessionObservation struct {
	UserID     string
	Username   string
	DeviceID   string
	DeviceName string
	TunnelIP   string
	RemoteIP   netip.Addr
	IsSite     bool
	BytesTotal uint64
	ObservedAt time.Time
}

// AnomalyCandidate is a detected behavioral anomaly before deduplication, persistence, and isolation.
type AnomalyCandidate struct {
	RuleKind          string
	Severity          string
	UserID            string
	Username          string
	DeviceID          string
	DeviceName        string
	TunnelIP          string
	Summary           string
	Detail            map[string]any
	ShouldAutoIsolate bool
}

// AnomalyEvent is a persisted security anomaly record in SQL.
type AnomalyEvent struct {
	ID             string
	GatewayID      string
	RuleKind       string
	Severity       string
	UserID         string
	Username       string
	DeviceID       string
	DeviceName     string
	TunnelIP       string
	Summary        string
	DetailJSON     string
	AutoIsolated   bool
	Status         string
	ResolvedBy     string
	ResolvedAt     *time.Time `json:",omitempty"`
	ResolveComment string
	DetectedAt     time.Time
}

// AnomalyFilter filters paginated anomaly event queries.
type AnomalyFilter struct {
	Status   string
	RuleKind string
	UserID   string
	Page     int
	PageSize int
}

// AnomalyPage is a paginated list of AnomalyEvent records.
type AnomalyPage struct {
	Items    []AnomalyEvent
	Total    int
	Page     int
	PageSize int
}
