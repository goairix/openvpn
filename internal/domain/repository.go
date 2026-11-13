package domain

import (
	"context"
	"openvpn-management/internal/gateway"
)

// Repository persists a state change, its policy snapshot and audit event atomically.
type Repository interface {
	State(context.Context) (State, error)
	Latest(context.Context) (gateway.Snapshot, error)
	Policy(context.Context, uint64) (gateway.Snapshot, error)
	Audit(context.Context) ([]Event, error)
	Record(context.Context, string, string) error
	Commit(context.Context, string, string, func(*State, uint64) (gateway.Snapshot, error)) error
}
