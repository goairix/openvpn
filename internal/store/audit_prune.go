package store

import (
	"context"

	"github.com/goairix/openvpn/internal/domain"
)

// AuditPage returns one newest-first page of audit events and the total event count using SQL LIMIT/OFFSET.
func (s *Store) AuditPage(ctx context.Context, page, pageSize int) ([]domain.Event, int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit").Scan(&total); err != nil {
		return nil, 0, err
	}
	if total == 0 || page-1 > (total-1)/pageSize {
		return []domain.Event{}, total, nil
	}
	offset := (page - 1) * pageSize
	rows, err := s.db.QueryContext(ctx, s.bind("SELECT created_at, actor, action FROM audit ORDER BY id DESC LIMIT ? OFFSET ?"), pageSize, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	events := make([]domain.Event, 0, pageSize)
	for rows.Next() {
		var event domain.Event
		if err := rows.Scan(&event.At, &event.Actor, &event.Action); err != nil {
			return nil, 0, err
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return events, total, nil
}

// AuditRecent returns up to limit most recent audit events in commit order (oldest first).
func (s *Store) AuditRecent(ctx context.Context, limit int) ([]domain.Event, error) {
	if limit <= 0 {
		return s.Audit(ctx)
	}
	rows, err := s.db.QueryContext(ctx, s.bind("SELECT created_at, actor, action FROM audit ORDER BY id DESC LIMIT ?"), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []domain.Event
	for rows.Next() {
		var event domain.Event
		if err := rows.Scan(&event.At, &event.Actor, &event.Action); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	return events, nil
}

// PrunePolicies removes old desired_policies snapshots while always retaining
// the newest keepRecent versions and keepVersion (typically the gateway's active version).
func (s *Store) PrunePolicies(ctx context.Context, keepRecent int, keepVersion uint64) (int64, error) {
	if keepRecent <= 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, s.bind("SELECT version FROM desired_policies ORDER BY version DESC LIMIT ?"), keepRecent)
	if err != nil {
		return 0, err
	}
	var kept []uint64
	for rows.Next() {
		var v uint64
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return 0, err
		}
		kept = append(kept, v)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	if len(kept) < keepRecent {
		return 0, tx.Commit()
	}
	cutoff := kept[len(kept)-1]
	res, err := tx.ExecContext(ctx, s.bind("DELETE FROM desired_policies WHERE version < ? AND version != ?"), cutoff, keepVersion)
	if err != nil {
		return 0, err
	}
	deleted, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return deleted, tx.Commit()
}
