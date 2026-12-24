package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

// ListBackupRecords returns recent backup records ordered newest first.
func (s *Store) ListBackupRecords(ctx context.Context, limit int) ([]obsmodel.BackupRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, s.bind(`
		SELECT id, kind, target, location, size_bytes, sha256, policy_version, status, error, created_by, created_at
		FROM backup_records
		ORDER BY created_at DESC, id DESC
		LIMIT ?
	`), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]obsmodel.BackupRecord, 0)
	for rows.Next() {
		var r obsmodel.BackupRecord
		var createdStr string
		if err := rows.Scan(&r.ID, &r.Kind, &r.Target, &r.Location, &r.SizeBytes, &r.SHA256, &r.PolicyVersion, &r.Status, &r.Error, &r.CreatedBy, &createdStr); err != nil {
			return nil, err
		}
		r.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetBackupRecord loads one backup record by ID.
func (s *Store) GetBackupRecord(ctx context.Context, id string) (obsmodel.BackupRecord, bool, error) {
	var r obsmodel.BackupRecord
	var createdStr string
	err := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, kind, target, location, size_bytes, sha256, policy_version, status, error, created_by, created_at
		FROM backup_records WHERE id = ?
	`), id).Scan(&r.ID, &r.Kind, &r.Target, &r.Location, &r.SizeBytes, &r.SHA256, &r.PolicyVersion, &r.Status, &r.Error, &r.CreatedBy, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return obsmodel.BackupRecord{}, false, nil
	}
	if err != nil {
		return obsmodel.BackupRecord{}, false, err
	}
	r.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	return r, true, nil
}

// InsertBackupRecord inserts one backup history row.
func (s *Store) InsertBackupRecord(ctx context.Context, r obsmodel.BackupRecord) error {
	_, err := s.db.ExecContext(ctx, s.bind(`
		INSERT INTO backup_records (
			id, kind, target, location, size_bytes, sha256, policy_version, status, error, created_by, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`), r.ID, r.Kind, r.Target, r.Location, r.SizeBytes, r.SHA256, r.PolicyVersion, r.Status, r.Error, r.CreatedBy, formatSessionTime(r.CreatedAt.UTC()))
	return err
}

// DeleteBackupRecord removes one backup history row by ID.
func (s *Store) DeleteBackupRecord(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, s.bind("DELETE FROM backup_records WHERE id = ?"), id)
	return err
}
