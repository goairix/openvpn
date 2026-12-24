// Package repository defines persistence contracts for desired and historical policy snapshots.
package repository

import (
	"context"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
)

// PolicySnapshotRepository reads desired/historical policy snapshots and prunes superseded versions.
type PolicySnapshotRepository interface {
	Latest(ctx context.Context) (accessmodel.PolicySnapshot, error)
	ByVersion(ctx context.Context, version uint64) (accessmodel.PolicySnapshot, error)
	Prune(ctx context.Context, keepRecent int, keepVersion uint64) (int64, error)
}
