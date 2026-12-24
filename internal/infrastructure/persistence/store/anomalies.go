package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

// InsertAnomaly persists one newly detected security anomaly event.
func (s *Store) InsertAnomaly(ctx context.Context, ev obsmodel.AnomalyEvent) error {
	gw := ev.GatewayID
	if gw == "" {
		gw = "default"
	}
	detail := ev.DetailJSON
	if detail == "" {
		detail = "{}"
	}
	autoIso := 0
	if ev.AutoIsolated {
		autoIso = 1
	}
	_, err := s.db.ExecContext(ctx, s.bind(`
		INSERT INTO anomaly_events (
			id, gateway_id, rule_kind, severity, user_id, username, device_id, device_name,
			tunnel_ip, summary, detail_json, auto_isolated, status, resolved_by, resolved_at, resolve_comment, detected_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '', ?)
	`), ev.ID, gw, ev.RuleKind, ev.Severity, ev.UserID, ev.Username, ev.DeviceID, ev.DeviceName,
		ev.TunnelIP, ev.Summary, detail, autoIso, ev.Status, formatSessionTime(ev.DetectedAt.UTC()))
	return err
}

// HasRecentAnomaly reports whether a matching (rule_kind, user_id, device_id) event was recorded since `since`.
func (s *Store) HasRecentAnomaly(ctx context.Context, ruleKind, userID, deviceID string, since time.Time) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, s.bind(`
		SELECT COUNT(*) FROM anomaly_events
		WHERE rule_kind = ? AND user_id = ? AND device_id = ? AND detected_at >= ?
	`), ruleKind, userID, deviceID, formatSessionTime(since.UTC())).Scan(&count)
	return count > 0, err
}

// GetAnomaly loads a single anomaly event by ID.
func (s *Store) GetAnomaly(ctx context.Context, id string) (obsmodel.AnomalyEvent, bool, error) {
	row := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, gateway_id, rule_kind, severity, user_id, username, device_id, device_name,
		       tunnel_ip, summary, detail_json, auto_isolated, status, resolved_by, resolved_at, resolve_comment, detected_at
		FROM anomaly_events
		WHERE id = ?
	`), id)
	ev, err := scanAnomalyRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return obsmodel.AnomalyEvent{}, false, nil
	}
	if err != nil {
		return obsmodel.AnomalyEvent{}, false, err
	}
	return ev, true, nil
}

// QueryAnomalies returns filtered, paginated anomaly events newest first.
func (s *Store) QueryAnomalies(ctx context.Context, filter obsmodel.AnomalyFilter) (obsmodel.AnomalyPage, error) {
	page := filter.Page
	if page <= 0 {
		page = 1
	}
	pageSize := filter.PageSize
	if pageSize <= 0 {
		pageSize = 30
	}
	if pageSize > 200 {
		pageSize = 200
	}
	var conds []string
	var args []any
	if st := strings.TrimSpace(filter.Status); st != "" {
		conds = append(conds, "status = ?")
		args = append(args, st)
	}
	if rk := strings.TrimSpace(filter.RuleKind); rk != "" {
		conds = append(conds, "rule_kind = ?")
		args = append(args, rk)
	}
	if u := strings.TrimSpace(filter.UserID); u != "" {
		conds = append(conds, "(user_id = ? OR username = ?)")
		args = append(args, u, u)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	var total int
	if err := s.db.QueryRowContext(ctx, s.bind("SELECT COUNT(*) FROM anomaly_events"+where), args...).Scan(&total); err != nil {
		return obsmodel.AnomalyPage{}, err
	}
	queryArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	rows, err := s.db.QueryContext(ctx, s.bind(`
		SELECT id, gateway_id, rule_kind, severity, user_id, username, device_id, device_name,
		       tunnel_ip, summary, detail_json, auto_isolated, status, resolved_by, resolved_at, resolve_comment, detected_at
		FROM anomaly_events`+where+`
		ORDER BY detected_at DESC, id DESC
		LIMIT ? OFFSET ?
	`), queryArgs...)
	if err != nil {
		return obsmodel.AnomalyPage{}, err
	}
	defer rows.Close()

	items := make([]obsmodel.AnomalyEvent, 0)
	for rows.Next() {
		ev, err := scanAnomalyRow(rows)
		if err != nil {
			return obsmodel.AnomalyPage{}, err
		}
		items = append(items, ev)
	}
	return obsmodel.AnomalyPage{
		Items:    items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, rows.Err()
}

// ResolveAnomaly updates an anomaly's status and resolution metadata.
func (s *Store) ResolveAnomaly(ctx context.Context, id, status, actor, comment string, resolvedAt time.Time) error {
	_, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE anomaly_events
		SET status = ?, resolved_by = ?, resolved_at = ?, resolve_comment = ?
		WHERE id = ?
	`), status, actor, formatSessionTime(resolvedAt.UTC()), comment, id)
	return err
}

// QueryRecentDeniedFlows returns denied flow buckets observed since `since` for scan detection.
func (s *Store) QueryRecentDeniedFlows(ctx context.Context, since time.Time) ([]obsmodel.FlowLogRecord, error) {
	rows, err := s.db.QueryContext(ctx, s.bind(`
		SELECT id, gateway_id, bucket_start, action, protocol, src_tunnel_ip, dst_ip, dst_port,
		       device_id, user_id, username, device_name, hits, first_seen, last_seen
		FROM flow_logs
		WHERE action = 'deny' AND last_seen >= ?
		LIMIT 10000
	`), formatSessionTime(since.UTC()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]obsmodel.FlowLogRecord, 0)
	for rows.Next() {
		var rec obsmodel.FlowLogRecord
		var bucketStr, firstStr, lastStr string
		if err := rows.Scan(
			&rec.ID, &rec.GatewayID, &bucketStr, &rec.Action, &rec.Protocol, &rec.SrcTunnelIP, &rec.DstIP, &rec.DstPort,
			&rec.DeviceID, &rec.UserID, &rec.Username, &rec.DeviceName, &rec.Hits, &firstStr, &lastStr,
		); err != nil {
			return nil, err
		}
		rec.BucketStart, _ = time.Parse(time.RFC3339Nano, bucketStr)
		rec.FirstSeen, _ = time.Parse(time.RFC3339Nano, firstStr)
		rec.LastSeen, _ = time.Parse(time.RFC3339Nano, lastStr)
		out = append(out, rec)
	}
	return out, rows.Err()
}

type anomalyScanner interface {
	Scan(dest ...any) error
}

func scanAnomalyRow(sc anomalyScanner) (obsmodel.AnomalyEvent, error) {
	var ev obsmodel.AnomalyEvent
	var autoIso int
	var resolvedStr, detectedStr string
	if err := sc.Scan(
		&ev.ID, &ev.GatewayID, &ev.RuleKind, &ev.Severity, &ev.UserID, &ev.Username, &ev.DeviceID, &ev.DeviceName,
		&ev.TunnelIP, &ev.Summary, &ev.DetailJSON, &autoIso, &ev.Status, &ev.ResolvedBy, &resolvedStr, &ev.ResolveComment, &detectedStr,
	); err != nil {
		return obsmodel.AnomalyEvent{}, err
	}
	ev.AutoIsolated = autoIso != 0
	ev.DetectedAt, _ = time.Parse(time.RFC3339Nano, detectedStr)
	if resolvedStr != "" {
		if t, err := time.Parse(time.RFC3339Nano, resolvedStr); err == nil {
			u := t.UTC()
			ev.ResolvedAt = &u
		}
	}
	return ev, nil
}
