// Package response defines output DTOs for observability application use cases.
package response

import obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"

// AuditPageResponse is a paginated list of human-readable audit entries.
type AuditPageResponse struct {
	Items    []obsmodel.FormattedAuditEvent `json:"Items"`
	Total    int                            `json:"Total"`
	Page     int                            `json:"Page"`
	PageSize int                            `json:"PageSize"`
}

// AuditExportResponse holds an encoded audit export payload and download metadata.
type AuditExportResponse struct {
	Format      string
	ContentType string
	Filename    string
	Body        []byte
}

// AlertWebhookView is the sanitized presentation of a configured alert webhook.
type AlertWebhookView struct {
	ID        string                `json:"ID"`
	Name      string                `json:"Name"`
	URL       string                `json:"URL"`
	Format    string                `json:"Format"`
	HasSecret bool                  `json:"HasSecret"`
	Events    []obsmodel.AlertEvent `json:"Events"`
	Enabled   bool                  `json:"Enabled"`
}

// AlertsResponse returns all configured alert webhooks and encryption readiness.
type AlertsResponse struct {
	Alerts               []AlertWebhookView `json:"Alerts"`
	EncryptionConfigured bool               `json:"EncryptionConfigured"`
}

// TestAlertResponse reports HTTP status and latency from a synchronous webhook probe.
type TestAlertResponse struct {
	StatusCode int   `json:"StatusCode"`
	LatencyMs  int64 `json:"LatencyMs"`
}

// SessionHistoryPageResponse is a paginated list of historical VPN sessions.
type SessionHistoryPageResponse struct {
	Items    []obsmodel.SessionHistoryRecord `json:"Items"`
	Total    int                             `json:"Total"`
	Page     int                             `json:"Page"`
	PageSize int                             `json:"PageSize"`
}
