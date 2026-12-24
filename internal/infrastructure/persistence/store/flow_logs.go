package store

import (
	"context"
	"strings"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

// UpsertFlowLogs inserts or merges aggregated flow buckets keyed by (gateway_id, bucket_start, action, protocol, src_tunnel_ip, dst_ip, dst_port).
func (s *Store) UpsertFlowLogs(ctx context.Context, records []obsmodel.FlowLogRecord) error {
	if len(records) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	updStmt, err := tx.PrepareContext(ctx, s.bind(`
		UPDATE flow_logs
		SET hits = CASE WHEN ? > hits THEN ? ELSE hits END,
		    last_seen = ?,
		    device_id = CASE WHEN device_id = '' THEN ? ELSE device_id END,
		    user_id = CASE WHEN user_id = '' THEN ? ELSE user_id END,
		    username = CASE WHEN username = '' THEN ? ELSE username END,
		    device_name = CASE WHEN device_name = '' THEN ? ELSE device_name END
		WHERE gateway_id = ? AND bucket_start = ? AND action = ? AND protocol = ? AND src_tunnel_ip = ? AND dst_ip = ? AND dst_port = ?
	`))
	if err != nil {
		return err
	}
	defer updStmt.Close()

	insStmt, err := tx.PrepareContext(ctx, s.bind(`
		INSERT INTO flow_logs (
			gateway_id, bucket_start, action, protocol, src_tunnel_ip, dst_ip, dst_port,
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
			rec.Hits, rec.Hits, lastStr,
			rec.DeviceID, rec.UserID, rec.Username, rec.DeviceName,
			gw, bucketStr, rec.Action, rec.Protocol, rec.SrcTunnelIP, rec.DstIP, rec.DstPort,
		)
		if err != nil {
			return err
		}
		affected, _ := res.RowsAffected()
		if affected == 0 {
			if _, err := insStmt.ExecContext(ctx,
				gw, bucketStr, rec.Action, rec.Protocol, rec.SrcTunnelIP, rec.DstIP, rec.DstPort,
				rec.DeviceID, rec.UserID, rec.Username, rec.DeviceName, rec.Hits, firstStr, lastStr,
			); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// QueryFlowLogs returns filtered, paginated connection-level flow logs ordered newest first.
func (s *Store) QueryFlowLogs(ctx context.Context, filter obsmodel.FlowLogFilter) (obsmodel.FlowLogPage, error) {
	page := filter.Page
	if page <= 0 {
		page = 1
	}
	pageSize := filter.PageSize
	if pageSize <= 0 {
		pageSize = 50
	}
	if pageSize > 5000 {
		pageSize = 5000
	}

	var conds []string
	var args []any
	if a := strings.TrimSpace(filter.Action); a != "" {
		conds = append(conds, "action = ?")
		args = append(args, a)
	}
	if p := strings.TrimSpace(filter.Protocol); p != "" {
		conds = append(conds, "protocol = ?")
		args = append(args, p)
	}
	if u := strings.TrimSpace(filter.UserID); u != "" {
		conds = append(conds, "(user_id = ? OR username = ?)")
		args = append(args, u, u)
	}
	if dst := strings.TrimSpace(filter.DstIP); dst != "" {
		conds = append(conds, "dst_ip = ?")
		args = append(args, dst)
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
	if err := s.db.QueryRowContext(ctx, s.bind("SELECT COUNT(*) FROM flow_logs"+where), args...).Scan(&total); err != nil {
		return obsmodel.FlowLogPage{}, err
	}

	queryArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	rows, err := s.db.QueryContext(ctx, s.bind(`
		SELECT id, gateway_id, bucket_start, action, protocol, src_tunnel_ip, dst_ip, dst_port,
		       device_id, user_id, username, device_name, hits, first_seen, last_seen
		FROM flow_logs`+where+`
		ORDER BY last_seen DESC, id DESC
		LIMIT ? OFFSET ?
	`), queryArgs...)
	if err != nil {
		return obsmodel.FlowLogPage{}, err
	}
	defer rows.Close()

	items := make([]obsmodel.FlowLogRecord, 0)
	for rows.Next() {
		var rec obsmodel.FlowLogRecord
		var bucketStr, firstStr, lastStr string
		if err := rows.Scan(
			&rec.ID, &rec.GatewayID, &bucketStr, &rec.Action, &rec.Protocol, &rec.SrcTunnelIP, &rec.DstIP, &rec.DstPort,
			&rec.DeviceID, &rec.UserID, &rec.Username, &rec.DeviceName, &rec.Hits, &firstStr, &lastStr,
		); err != nil {
			return obsmodel.FlowLogPage{}, err
		}
		rec.BucketStart, _ = time.Parse(time.RFC3339Nano, bucketStr)
		rec.FirstSeen, _ = time.Parse(time.RFC3339Nano, firstStr)
		rec.LastSeen, _ = time.Parse(time.RFC3339Nano, lastStr)
		items = append(items, rec)
	}
	return obsmodel.FlowLogPage{
		Items:    items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, rows.Err()
}

// PurgeOldFlowLogs deletes flow log buckets older than before.
func (s *Store) PurgeOldFlowLogs(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, s.bind("DELETE FROM flow_logs WHERE bucket_start < ?"), formatSessionTime(before.UTC()))
	return err
}
