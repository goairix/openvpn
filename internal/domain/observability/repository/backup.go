package repository

import (
	"context"

	"github.com/goairix/openvpn/internal/domain/observability/model"
)

// BackupRepository persists backup history records, BackupConfig, and logical/binary DB snapshots.
type BackupRepository interface {
	ListBackups(ctx context.Context, limit int) ([]model.BackupRecord, error)
	GetBackup(ctx context.Context, id string) (model.BackupRecord, bool, error)
	InsertBackup(ctx context.Context, rec model.BackupRecord) error
	DeleteBackup(ctx context.Context, id string) error

	ReadBackupConfig(ctx context.Context) (model.BackupConfig, error)
	SaveBackupConfig(ctx context.Context, cfg model.BackupConfig) error

	ExportLogicalState(ctx context.Context) (driver string, policyVersion uint64, stateJSON []byte, err error)
	IsPostgres() bool
	SQLiteVacuumInto(ctx context.Context, destPath string) error
}
