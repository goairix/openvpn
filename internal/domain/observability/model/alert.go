package model

import (
	"strings"
	"time"
)

// AlertEvent identifies one subscribable platform alert category.
type AlertEvent string

const (
	AlertPolicyPublishFailed AlertEvent = "policy.publish_failed"
	AlertDeviceIsolated      AlertEvent = "device.isolated"
	AlertGatewayUnhealthy    AlertEvent = "gateway.unhealthy"
	AlertCertExpiring        AlertEvent = "cert.expiring"
	AlertLDAPSyncFailed      AlertEvent = "ldap.sync_failed"
	AlertAdminRoleChanged    AlertEvent = "admin.role_changed"
	AlertAccessRequestNew    AlertEvent = "access_request.created"
	AlertAccessRequestDecide AlertEvent = "access_request.decided"
	AlertReviewStarted       AlertEvent = "review.campaign_started"
	AlertReviewDueSoon       AlertEvent = "review.campaign_due_soon"
	AlertReviewOverdue       AlertEvent = "review.campaign_overdue"
	AlertSecurityAnomaly     AlertEvent = "security.anomaly_detected"
	AlertGatewayNodeOffline  AlertEvent = "gateway.node_offline"
	AlertSiteHAFailover      AlertEvent = "site.ha_failover"
	AlertBackupFailed        AlertEvent = "backup.failed"
)

// AlertWebhook configures one persisted outbound webhook notification target.
type AlertWebhook struct {
	ID              string
	Name            string
	URL             string
	Format          string
	EncryptedSecret string
	Events          []AlertEvent
	Enabled         bool
}

// AlertTarget is a resolved outbound webhook target holding the decrypted signing secret in memory only.
type AlertTarget struct {
	ID     string
	Name   string
	URL    string
	Format string
	Secret string
}

// AlertMessage describes one alert occurrence to deliver to subscribed webhook targets.
type AlertMessage struct {
	Event       AlertEvent
	Title       string
	Body        string
	Fingerprint string
	At          time.Time
}

// ValidWebhookFormat reports whether format is a supported webhook payload dialect.
func ValidWebhookFormat(format string) bool {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "generic", "feishu", "dingtalk", "wecom", "slack":
		return true
	default:
		return false
	}
}

// ValidAlertEvent reports whether event is a known subscribable AlertEvent.
func ValidAlertEvent(event AlertEvent) bool {
	switch event {
	case AlertPolicyPublishFailed,
		AlertDeviceIsolated,
		AlertGatewayUnhealthy,
		AlertCertExpiring,
		AlertLDAPSyncFailed,
		AlertAdminRoleChanged,
		AlertAccessRequestNew,
		AlertAccessRequestDecide,
		AlertReviewStarted,
		AlertReviewDueSoon,
		AlertReviewOverdue,
		AlertSecurityAnomaly,
		AlertGatewayNodeOffline,
		AlertSiteHAFailover,
		AlertBackupFailed:
		return true
	default:
		return false
	}
}
