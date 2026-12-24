// Package model contains domain models for audit logs, alert webhooks, and VPN session history.
package model

import "time"

// AuditEvent is an immutable administrative or self-service audit record.
type AuditEvent struct {
	At     string
	Actor  string
	Action string
}

// AuditFilter selects audit records by actor, action prefix, UTC window, and page slice.
type AuditFilter struct {
	Actor        string
	ActionPrefix string
	From         time.Time
	To           time.Time
	Limit        int
	Offset       int
}

// FormattedAuditEvent is a human-readable view of an AuditEvent preserving the original evidence fields.
type FormattedAuditEvent struct {
	AuditEvent
	ActorName string
	Operation string
	Target    string
	Detail    string
	Result    string
}

// AuditCatalog provides lookup tables used to resolve human-readable names when formatting audit entries.
type AuditCatalog struct {
	UserNames       map[string]string
	ResourceNames   map[string]string
	SiteNames       map[string]string
	DepartmentNames map[string]string
	GroupNames      map[string]string
	DeviceOwners    map[string]string
}
