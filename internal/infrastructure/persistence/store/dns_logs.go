package store

import (
	"context"
	"strings"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

// UpsertDNSLogs inserts or merges aggregated DNS query buckets keyed by (gateway_id, bucket_start, src_tunnel_ip, qname, qtype, action).
func (s *Store) UpsertDNSLogs(ctx context.Context, records []obsmodel.DNSQueryLogRecord) error {
	if len(records) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	updStmt, err := tx.PrepareContext(ctx, s.bind(`
		UPDATE dns_query_logs
		SET hits = CASE WHEN ? > hits THEN ? ELSE hits END,
		    answer = CASE WHEN ? != '' THEN ? ELSE answer END,
		    last_seen = ?,
		    device_id = CASE WHEN device_id = '' THEN ? ELSE device_id END,
		    user_id = CASE WHEN user_id = '' THEN ? ELSE user_id END,
		    username = CASE WHEN username = '' THEN ? ELSE username END,
		    device_name = CASE WHEN device_name = '' THEN ? ELSE device_name END
		WHERE gateway_id = ? AND bucket_start = ? AND src_tunnel_ip = ? AND qname = ? AND qtype = ? AND action = ?
	`))
	if err != nil {
		return err
	}
	defer updStmt.Close()

	insStmt, err := tx.PrepareContext(ctx, s.bind(`
		INSERT INTO dns_query_logs (
			gateway_id, bucket_start, src_tunnel_ip, qname, qtype, action, answer,
			device_id, user_id, username, device_name, hits, first_seen, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`))
	if err != nil {
		return err
	}
	defer insStmt.Close()

	for _, rec := range records {
		gw := rec.GatewayID
		if gw == "" {
			gw = "default"
		}
		bucketStr := formatSessionTime(rec.BucketStart.UTC())
		firstStr := formatSessionTime(rec.FirstSeen.UTC())
		lastStr := formatSessionTime(rec.LastSeen.UTC())

		res, err := updStmt.ExecContext(ctx,
			rec.Hits, rec.Hits, rec.Answer, rec.Answer, lastStr,
			rec.DeviceID, rec.UserID, rec.Username, rec.DeviceName,
			gw, bucketStr, rec.SrcTunnelIP, rec.QName, rec.QType, rec.Action,
		)
		if err != nil {
			return err
		}
		affected, _ := res.RowsAffected()
		if affected == 0 {
			if _, err := insStmt.ExecContext(ctx,
				gw, bucketStr, rec.SrcTunnelIP, rec.QName, rec.QType, rec.Action, rec.Answer,
				rec.DeviceID, rec.UserID, rec.Username, rec.DeviceName, rec.Hits, firstStr, lastStr,
			); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// QueryDNSLogs returns filtered, paginated DNS query audit logs ordered newest first.
func (s *Store) QueryDNSLogs(ctx context.Context, filter obsmodel.DNSQueryLogFilter) (obsmodel.DNSQueryLogPage, error) {
	page := filter.Page
	if page <= 0 {
		page = 1
	}
	pageSize := filter.PageSize
	if pageSize <= 0 {
		pageSize = 50
	}
	if pageSize > 500 {
		pageSize = 500
	}

	var conds []string
	var args []any
	if a := strings.TrimSpace(filter.Action); a != "" {
		conds = append(conds, "action = ?")
		args = append(args, a)
	}
	if q := strings.ToLower(strings.TrimSpace(filter.QName)); q != "" {
		conds = append(conds, "qname LIKE ?")
		args = append(args, "%"+q+"%")
	}
	if u := strings.TrimSpace(filter.UserID); u != "" {
		conds = append(conds, "(user_id = ? OR username = ?)")
		args = append(args, u, u)
	}
	if !filter.From.IsZero() {
		conds = append(conds, "last_seen >= ?")
		args = append(args, formatSessionTime(filter.From.UTC()))
	}
	if !filter.To.IsZero() {
		conds = append(conds, "first_seen <= ?")
		args = append(args, formatSessionTime(filter.To.UTC()))
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := s.db.QueryRowContext(ctx, s.bind("SELECT COUNT(*) FROM dns_query_logs"+where), args...).Scan(&total); err != nil {
		return obsmodel.DNSQueryLogPage{}, err
	}

	queryArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	rows, err := s.db.QueryContext(ctx, s.bind(`
		SELECT id, gateway_id, bucket_start, src_tunnel_ip, qname, qtype, action, answer,
		       device_id, user_id, username, device_name, hits, first_seen, last_seen
		FROM dns_query_logs`+where+`
		ORDER BY last_seen DESC, id DESC
		LIMIT ? OFFSET ?
	`), queryArgs...)
	if err != nil {
		return obsmodel.DNSQueryLogPage{}, err
	}
	defer rows.Close()

	items := make([]obsmodel.DNSQueryLogRecord, 0)
	for rows.Next() {
		var rec obsmodel.DNSQueryLogRecord
		var bucketStr, firstStr, lastStr string
		if err := rows.Scan(
			&rec.ID, &rec.GatewayID, &bucketStr, &rec.SrcTunnelIP, &rec.QName, &rec.QType, &rec.Action, &rec.Answer,
			&rec.DeviceID, &rec.UserID, &rec.Username, &rec.DeviceName, &rec.Hits, &firstStr, &lastStr,
		); err != nil {
			return obsmodel.DNSQueryLogPage{}, err
		}
		rec.BucketStart, _ = time.Parse(time.RFC3339Nano, bucketStr)
		rec.FirstSeen, _ = time.Parse(time.RFC3339Nano, firstStr)
		rec.LastSeen, _ = time.Parse(time.RFC3339Nano, lastStr)
		items = append(items, rec)
	}
	return obsmodel.DNSQueryLogPage{
		Items:    items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, rows.Err()
}

// PurgeOldDNSLogs deletes DNS query log buckets older than before.
func (s *Store) PurgeOldDNSLogs(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, s.bind("DELETE FROM dns_query_logs WHERE bucket_start < ?"), formatSessionTime(before.UTC()))
	return err
}
