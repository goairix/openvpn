// Package command defines input commands for observability application use cases.
package command

import (
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

// AuditQueryCommand specifies filters and pagination for listing formatted audit entries.
type AuditQueryCommand struct {
	Actor        string
	ActionPrefix string
	From         time.Time
	To           time.Time
	Query        string
	Page         int
	PageSize     int
}

// AuditExportCommand specifies filters and output format ("csv" or "json") for exporting audit entries.
type AuditExportCommand struct {
	Actor        string
	ActionPrefix string
	From         time.Time
	To           time.Time
	Query        string
	Format       string
}

// AlertWebhookInput represents one webhook configuration submitted by an administrator.
type AlertWebhookInput struct {
	ID          string                `json:"ID"`
	Name        string                `json:"Name"`
	URL         string                `json:"URL"`
	Format      string                `json:"Format"`
	Secret      string                `json:"Secret"`
	ClearSecret bool                  `json:"ClearSecret"`
	Events      []obsmodel.AlertEvent `json:"Events"`
	Enabled     bool                  `json:"Enabled"`
}

// SaveAlertsCommand replaces the full list of configured alert webhook targets.
type SaveAlertsCommand struct {
	Alerts []AlertWebhookInput `json:"Alerts"`
}

// TestAlertCommand delivers a synchronous connectivity test message to one webhook target.
type TestAlertCommand struct {
	AlertWebhookInput
}

// SessionHistoryQueryCommand specifies filters and pagination for VPN session history.
type SessionHistoryQueryCommand struct {
	Protocol string
	UserID   string
	From     time.Time
	To       time.Time
	Page     int
	PageSize int
}
