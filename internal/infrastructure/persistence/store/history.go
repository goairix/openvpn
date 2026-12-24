package store

import (
	"context"
	"slices"
	"strings"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

var _ domain.SessionHistoryStore = (*Store)(nil)

func (s *Store) UpsertSessionHistory(ctx context.Context, rec domain.SessionHistoryRecord) error {
	if rec.ConnectedAt.IsZero() {
		rec.ConnectedAt = time.Now().UTC()
	}
	if rec.LastSeenAt.IsZero() {
		rec.LastSeenAt = rec.ConnectedAt
	}
	disc := ""
	if rec.DisconnectedAt != nil && !rec.DisconnectedAt.IsZero() {
		disc = formatSessionTime(*rec.DisconnectedAt)
	}
	dur := rec.DurationSeconds
	if dur < 0 {
		dur = 0
	}
	_, err := s.db.ExecContext(ctx, s.bind(`
		INSERT INTO session_history (
			session_key, protocol, device_id, user_id, username, device_name,
			tunnel_ip, remote_addr, connected_at, last_seen_at, disconnected_at,
			duration_seconds, bytes_rx, bytes_tx
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(session_key) DO UPDATE SET
			remote_addr = excluded.remote_addr,
			last_seen_at = excluded.last_seen_at,
			duration_seconds = excluded.duration_seconds,
			bytes_rx = CASE WHEN excluded.bytes_rx > session_history.bytes_rx THEN excluded.bytes_rx ELSE session_history.bytes_rx END,
			bytes_tx = CASE WHEN excluded.bytes_tx > session_history.bytes_tx THEN excluded.bytes_tx ELSE session_history.bytes_tx END
		WHERE session_history.disconnected_at = ''
	`),
		rec.SessionKey,
		string(rec.Protocol.Effective()),
		rec.DeviceID,
		rec.UserID,
		rec.Username,
		rec.DeviceName,
		rec.TunnelIP,
		rec.RemoteAddr,
		formatSessionTime(rec.ConnectedAt),
		formatSessionTime(rec.LastSeenAt),
		disc,
		dur,
		int64(rec.BytesRx),
		int64(rec.BytesTx),
	)
	return err
}

func (s *Store) CloseSessionHistory(ctx context.Context, sessionKey string, disconnectedAt time.Time, durationSeconds int64, bytesRx, bytesTx uint64) error {
	if disconnectedAt.IsZero() {
		disconnectedAt = time.Now().UTC()
	}
	if durationSeconds < 0 {
		durationSeconds = 0
	}
	_, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE session_history
		SET disconnected_at = ?,
			last_seen_at = ?,
			duration_seconds = ?,
			bytes_rx = CASE WHEN ? > bytes_rx THEN ? ELSE bytes_rx END,
			bytes_tx = CASE WHEN ? > bytes_tx THEN ? ELSE bytes_tx END
		WHERE session_key = ? AND disconnected_at = ''
	`), formatSessionTime(disconnectedAt), formatSessionTime(disconnectedAt), durationSeconds, int64(bytesRx), int64(bytesRx), int64(bytesTx), int64(bytesTx), sessionKey)
	return err
}

// CloseStaleOpenSessions closes any open session rows for protocol whose session_key is not in activeKeys,
// using each row's last_seen_at as disconnected_at so admin restarts never inflate durations.
func (s *Store) CloseStaleOpenSessions(ctx context.Context, protocol domain.VPNProtocol, activeKeys []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, s.bind(`
		SELECT id, session_key, connected_at, last_seen_at
		FROM session_history
		WHERE protocol = ? AND disconnected_at = ''
	`), string(protocol.Effective()))
	if err != nil {
		return err
	}
	type stale struct {
		id      int64
		connRaw string
		seenRaw string
	}
	var toClose []stale
	for rows.Next() {
		var id int64
		var key, connRaw, seenRaw string
		if err := rows.Scan(&id, &key, &connRaw, &seenRaw); err != nil {
			rows.Close()
			return err
		}
		if !slices.Contains(activeKeys, key) {
			toClose = append(toClose, stale{id: id, connRaw: connRaw, seenRaw: seenRaw})
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	for _, item := range toClose {
		connAt, _ := parseSessionTime(item.connRaw)
		seenAt, err := parseSessionTime(item.seenRaw)
		if err != nil {
			seenAt = connAt
		}
		dur := int64(seenAt.Sub(connAt).Seconds())
		if dur < 0 {
			dur = 0
		}
		if _, err := tx.ExecContext(ctx, s.bind(`
			UPDATE session_history SET disconnected_at = ?, duration_seconds = ? WHERE id = ?
		`), formatSessionTime(seenAt), dur, item.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) QuerySessionHistory(ctx context.Context, filter domain.SessionHistoryFilter) ([]domain.SessionHistoryRecord, int, error) {
	clauses := make([]string, 0, 4)
	args := make([]any, 0, 6)
	if proto := strings.ToLower(strings.TrimSpace(filter.Protocol)); proto != "" {
		clauses = append(clauses, "protocol = ?")
		args = append(args, proto)
	}
	if userID := strings.TrimSpace(filter.UserID); userID != "" {
		clauses = append(clauses, "user_id = ?")
		args = append(args, userID)
	}
	if !filter.From.IsZero() {
		clauses = append(clauses, "connected_at >= ?")
		args = append(args, formatSessionTime(filter.From))
	}
	if !filter.To.IsZero() {
		clauses = append(clauses, "connected_at <= ?")
		args = append(args, formatSessionTime(filter.To))
	}
	where := ""
	if len(clauses) > 0 {
		where = " WHERE " + strings.Join(clauses, " AND ")
	}
	var total int
	if err := s.db.QueryRowContext(ctx, s.bind("SELECT COUNT(*) FROM session_history"+where), args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if total == 0 || (filter.Offset > 0 && filter.Offset >= total) {
		return []domain.SessionHistoryRecord{}, total, nil
	}
	query := `SELECT id, session_key, protocol, device_id, user_id, username, device_name,
		tunnel_ip, remote_addr, connected_at, last_seen_at, disconnected_at,
		duration_seconds, bytes_rx, bytes_tx
		FROM session_history` + where + " ORDER BY connected_at DESC, id DESC"
	queryArgs := append([]any(nil), args...)
	if filter.Limit > 0 {
		query += " LIMIT ? OFFSET ?"
		queryArgs = append(queryArgs, filter.Limit, max(filter.Offset, 0))
	}
	rows, err := s.db.QueryContext(ctx, s.bind(query), queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]domain.SessionHistoryRecord, 0)
	for rows.Next() {
		var rec domain.SessionHistoryRecord
		var protoStr, connRaw, seenRaw, discRaw string
		var rx, tx int64
		if err := rows.Scan(
			&rec.ID, &rec.SessionKey, &protoStr, &rec.DeviceID, &rec.UserID, &rec.Username, &rec.DeviceName,
			&rec.TunnelIP, &rec.RemoteAddr, &connRaw, &seenRaw, &discRaw, &rec.DurationSeconds, &rx, &tx,
		); err != nil {
			return nil, 0, err
		}
		rec.Protocol = domain.VPNProtocol(protoStr)
		rec.ConnectedAt, _ = parseSessionTime(connRaw)
		rec.LastSeenAt, _ = parseSessionTime(seenRaw)
		if discRaw != "" {
			if parsed, err := parseSessionTime(discRaw); err == nil {
				rec.DisconnectedAt = &parsed
			}
		}
		if rx > 0 {
			rec.BytesRx = uint64(rx)
		}
		if tx > 0 {
			rec.BytesTx = uint64(tx)
		}
		out = append(out, rec)
	}
	return out, total, rows.Err()
}

func (s *Store) PurgeOldSessionHistory(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.bind("DELETE FROM session_history WHERE disconnected_at != '' AND disconnected_at < ?"), formatSessionTime(cutoff))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
