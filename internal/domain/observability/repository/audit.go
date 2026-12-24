// Package repository defines persistence contracts for the observability bounded context.
package repository

import (
	"context"

	"github.com/goairix/openvpn/internal/domain/observability/model"
)

// AuditRepository reads and appends audit events and supplies the name-resolution catalog.
type AuditRepository interface {
	// Query returns audit events in reverse chronological order along with the total matched count.
	Query(ctx context.Context, filter model.AuditFilter) ([]model.AuditEvent, int, error)
	// SupportsSQLQuery reports whether Query executes server-side filtering and pagination.
	SupportsSQLQuery() bool
	// All returns all audit events in commit order.
	All(ctx context.Context) ([]model.AuditEvent, error)
	// Record appends a read-side audit event without bumping desired_policies.version.
	Record(ctx context.Context, actor, action string) error
	// Catalog returns the current entity display-name catalog used to render audit entries.
	Catalog(ctx context.Context) (model.AuditCatalog, error)
}
