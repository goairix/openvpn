package store

import (
	"context"
	"strings"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

// InsertLinkQualitySamples persists a batch of link quality probe observations.
func (s *Store) InsertLinkQualitySamples(ctx context.Context, samples []netmodel.LinkQualitySample) error {
	if len(samples) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt := s.bind(`
		INSERT INTO link_quality_samples (
			gateway_id, target_kind, target_id, target_addr, sampled_at,
			rtt_ms, jitter_ms, loss_pct, reachable, status
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	for _, sm := range samples {
		if sm.GatewayID == "" {
			sm.GatewayID = "default"
		}
		if sm.SampledAt.IsZero() {
			sm.SampledAt = time.Now().UTC()
		}
		if sm.Status == "" {
			if sm.Reachable {
				sm.Status = "healthy"
			} else {
				sm.Status = "down"
			}
		}
		if _, err := tx.ExecContext(ctx, stmt,
			sm.GatewayID, sm.TargetKind, sm.TargetID, sm.TargetAddr,
			sm.SampledAt.UTC().Format(time.RFC3339Nano),
			sm.RTTMs, sm.JitterMs, sm.LossPct, s.boolVal(sm.Reachable), sm.Status,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListRecentLinkQuality queries recent link quality samples filtered optionally by gateway and kind.
func (s *Store) ListRecentLinkQuality(ctx context.Context, gatewayID, targetKind string, limit int) ([]netmodel.LinkQualitySample, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var where []string
	var args []any
	if g := strings.TrimSpace(gatewayID); g != "" {
		where = append(where, "gateway_id = ?")
		args = append(args, g)
	}
	if k := strings.TrimSpace(targetKind); k != "" {
		where = append(where, "target_kind = ?")
		args = append(args, k)
	}
	q := `SELECT id, gateway_id, target_kind, target_id, target_addr, sampled_at, rtt_ms, jitter_ms, loss_pct, reachable, status FROM link_quality_samples`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY sampled_at DESC, id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, s.bind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []netmodel.LinkQualitySample
	for rows.Next() {
		var sm netmodel.LinkQualitySample
		var sampledRaw string
		var reachRaw any
		if err := rows.Scan(
			&sm.ID, &sm.GatewayID, &sm.TargetKind, &sm.TargetID, &sm.TargetAddr,
			&sampledRaw, &sm.RTTMs, &sm.JitterMs, &sm.LossPct, &reachRaw, &sm.Status,
		); err != nil {
			return nil, err
		}
		sm.SampledAt = parseReqTime(sampledRaw)
		sm.Reachable = scanBoolAny(reachRaw)
		out = append(out, sm)
	}
	return out, rows.Err()
}

// PurgeLinkQualitySamples removes samples older than before.
func (s *Store) PurgeLinkQualitySamples(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, s.bind(`DELETE FROM link_quality_samples WHERE sampled_at < ?`),
		before.UTC().Format(time.RFC3339Nano))
	return err
}

// InsertFailoverEvent persists one automatic or manual SD-WAN route switch audit event.
func (s *Store) InsertFailoverEvent(ctx context.Context, ev netmodel.LinkFailoverEvent) error {
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	if ev.Actor == "" {
		ev.Actor = "system"
	}
	_, err := s.db.ExecContext(ctx, s.bind(`
		INSERT INTO link_failover_events (created_at, scope, from_id, to_id, kind, reason, actor)
		VALUES (?, ?, ?, ?, ?, ?, ?)`),
		ev.CreatedAt.UTC().Format(time.RFC3339Nano),
		ev.Scope, ev.FromID, ev.ToID, ev.Kind, ev.Reason, ev.Actor,
	)
	return err
}

// ListFailoverEvents lists recent SD-WAN route switch events newest first.
func (s *Store) ListFailoverEvents(ctx context.Context, limit int) ([]netmodel.LinkFailoverEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, s.bind(`
		SELECT id, created_at, scope, from_id, to_id, kind, reason, actor
		FROM link_failover_events
		ORDER BY created_at DESC, id DESC LIMIT ?`), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []netmodel.LinkFailoverEvent
	for rows.Next() {
		var ev netmodel.LinkFailoverEvent
		var createdRaw string
		if err := rows.Scan(&ev.ID, &createdRaw, &ev.Scope, &ev.FromID, &ev.ToID, &ev.Kind, &ev.Reason, &ev.Actor); err != nil {
			return nil, err
		}
		ev.CreatedAt = parseReqTime(createdRaw)
		out = append(out, ev)
	}
	return out, rows.Err()
}
