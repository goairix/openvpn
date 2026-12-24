package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
)

// EnsureDefaultCluster idempotently seeds the built-in 'default' gateway group and local Unix socket gateway.
func (s *Store) EnsureDefaultCluster(ctx context.Context, localSocket string, now time.Time) error {
	nowStr := formatSessionTime(now.UTC())
	if _, err := s.db.ExecContext(ctx, s.bind(`
		INSERT INTO gateway_groups (id, name, region, mode, description, created_at, updated_at)
		VALUES ('default', '默认网关组', 'local', 'active_standby', '内置本机主网关组', ?, ?)
		ON CONFLICT(id) DO NOTHING
	`), nowStr, nowStr); err != nil {
		return err
	}
	if localSocket != "" {
		if _, err := s.db.ExecContext(ctx, s.bind(`
			INSERT INTO gateways (
				id, group_id, name, transport, endpoint, public_host, role, priority, enabled,
				cert_fingerprint, cert_expires_at, status, last_seen_at, last_error, created_at, updated_at
			) VALUES ('default', 'default', '本机主网关', 'unix_socket', ?, '', 'primary', 10, 1, '', '', 'online', ?, '', ?, ?)
			ON CONFLICT(id) DO UPDATE SET endpoint = excluded.endpoint, updated_at = excluded.updated_at
			WHERE gateways.transport = 'unix_socket'
		`), localSocket, nowStr, nowStr, nowStr); err != nil {
			// Fallback for SQLite versions where WHERE on DO UPDATE could fail or be unnecessary:
			_, _ = s.db.ExecContext(ctx, s.bind(`
				INSERT INTO gateways (
					id, group_id, name, transport, endpoint, public_host, role, priority, enabled,
					cert_fingerprint, cert_expires_at, status, last_seen_at, last_error, created_at, updated_at
				) VALUES ('default', 'default', '本机主网关', 'unix_socket', ?, '', 'primary', 10, 1, '', '', 'online', ?, '', ?, ?)
				ON CONFLICT(id) DO NOTHING
			`), localSocket, nowStr, nowStr, nowStr)
		}
	}
	return nil
}

// ListGatewayGroups returns all configured gateway groups ordered by ID.
func (s *Store) ListGatewayGroups(ctx context.Context) ([]gwmodel.GatewayGroup, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, region, mode, description, created_at, updated_at
		FROM gateway_groups
		ORDER BY CASE WHEN id = 'default' THEN 0 ELSE 1 END, id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]gwmodel.GatewayGroup, 0)
	for rows.Next() {
		var g gwmodel.GatewayGroup
		var createdStr, updatedStr string
		if err := rows.Scan(&g.ID, &g.Name, &g.Region, &g.Mode, &g.Description, &createdStr, &updatedStr); err != nil {
			return nil, err
		}
		g.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		g.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
		out = append(out, g)
	}
	return out, rows.Err()
}

// GetGatewayGroup loads one gateway group by ID.
func (s *Store) GetGatewayGroup(ctx context.Context, id string) (gwmodel.GatewayGroup, bool, error) {
	var g gwmodel.GatewayGroup
	var createdStr, updatedStr string
	err := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, name, region, mode, description, created_at, updated_at
		FROM gateway_groups WHERE id = ?
	`), id).Scan(&g.ID, &g.Name, &g.Region, &g.Mode, &g.Description, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return gwmodel.GatewayGroup{}, false, nil
	}
	if err != nil {
		return gwmodel.GatewayGroup{}, false, err
	}
	g.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	g.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	return g, true, nil
}

// UpsertGatewayGroup inserts or updates one gateway group.
func (s *Store) UpsertGatewayGroup(ctx context.Context, g gwmodel.GatewayGroup) error {
	createdStr := formatSessionTime(g.CreatedAt.UTC())
	updatedStr := formatSessionTime(g.UpdatedAt.UTC())
	_, err := s.db.ExecContext(ctx, s.bind(`
		INSERT INTO gateway_groups (id, name, region, mode, description, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			region = excluded.region,
			mode = excluded.mode,
			description = excluded.description,
			updated_at = excluded.updated_at
	`), g.ID, g.Name, g.Region, g.Mode, g.Description, createdStr, updatedStr)
	return err
}

// DeleteGatewayGroup deletes a gateway group by ID.
func (s *Store) DeleteGatewayGroup(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, s.bind("DELETE FROM gateway_groups WHERE id = ?"), id)
	return err
}

// CountGatewaysInGroup counts gateways assigned to groupID.
func (s *Store) CountGatewaysInGroup(ctx context.Context, groupID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, s.bind("SELECT COUNT(*) FROM gateways WHERE group_id = ?"), groupID).Scan(&n)
	return n, err
}

// ListGateways returns all registered gateways ordered by group and priority.
func (s *Store) ListGateways(ctx context.Context) ([]gwmodel.GatewayNode, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, group_id, name, transport, endpoint, public_host, role, priority, enabled,
		       cert_fingerprint, cert_expires_at, status, last_seen_at, last_error, created_at, updated_at
		FROM gateways
		ORDER BY CASE WHEN id = 'default' THEN 0 ELSE 1 END, group_id, priority, id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]gwmodel.GatewayNode, 0)
	for rows.Next() {
		gw, err := scanGatewayRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, gw)
	}
	return out, rows.Err()
}

// GetGateway loads one gateway node by ID.
func (s *Store) GetGateway(ctx context.Context, id string) (gwmodel.GatewayNode, bool, error) {
	row := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, group_id, name, transport, endpoint, public_host, role, priority, enabled,
		       cert_fingerprint, cert_expires_at, status, last_seen_at, last_error, created_at, updated_at
		FROM gateways WHERE id = ?
	`), id)
	gw, err := scanGatewayRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return gwmodel.GatewayNode{}, false, nil
	}
	if err != nil {
		return gwmodel.GatewayNode{}, false, err
	}
	return gw, true, nil
}

// UpsertGateway inserts or updates one gateway node.
func (s *Store) UpsertGateway(ctx context.Context, gw gwmodel.GatewayNode) error {
	enabled := 0
	if gw.Enabled {
		enabled = 1
	}
	expStr := ""
	if gw.CertExpiresAt != nil {
		expStr = formatSessionTime(gw.CertExpiresAt.UTC())
	}
	seenStr := ""
	if gw.LastSeenAt != nil {
		seenStr = formatSessionTime(gw.LastSeenAt.UTC())
	}
	createdStr := formatSessionTime(gw.CreatedAt.UTC())
	updatedStr := formatSessionTime(gw.UpdatedAt.UTC())
	_, err := s.db.ExecContext(ctx, s.bind(`
		INSERT INTO gateways (
			id, group_id, name, transport, endpoint, public_host, role, priority, enabled,
			cert_fingerprint, cert_expires_at, status, last_seen_at, last_error, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			group_id = excluded.group_id,
			name = excluded.name,
			transport = excluded.transport,
			endpoint = excluded.endpoint,
			public_host = excluded.public_host,
			role = excluded.role,
			priority = excluded.priority,
			enabled = excluded.enabled,
			cert_fingerprint = excluded.cert_fingerprint,
			cert_expires_at = excluded.cert_expires_at,
			status = excluded.status,
			last_seen_at = excluded.last_seen_at,
			last_error = excluded.last_error,
			updated_at = excluded.updated_at
	`), gw.ID, gw.GroupID, gw.Name, gw.Transport, gw.Endpoint, gw.PublicHost, gw.Role, gw.Priority, enabled,
		gw.CertFingerprint, expStr, gw.Status, seenStr, gw.LastError, createdStr, updatedStr)
	return err
}

// DeleteGateway removes a gateway node and its publish state.
func (s *Store) DeleteGateway(ctx context.Context, id string) error {
	_, _ = s.db.ExecContext(ctx, s.bind("DELETE FROM gateway_publish_state WHERE gateway_id = ?"), id)
	_, err := s.db.ExecContext(ctx, s.bind("DELETE FROM gateways WHERE id = ?"), id)
	return err
}

// UpdateGatewayHealth updates a gateway's live health status and last_seen_at timestamp.
func (s *Store) UpdateGatewayHealth(ctx context.Context, id, status, lastErr string, seenAt time.Time) error {
	seenStr := ""
	if !seenAt.IsZero() {
		seenStr = formatSessionTime(seenAt.UTC())
	}
	nowStr := formatSessionTime(time.Now().UTC())
	_, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE gateways
		SET status = ?, last_error = ?, last_seen_at = CASE WHEN ? != '' THEN ? ELSE last_seen_at END, updated_at = ?
		WHERE id = ?
	`), status, lastErr, seenStr, seenStr, nowStr, id)
	return err
}

// ListGatewayPublishStates returns the latest publish receipt for every gateway.
func (s *Store) ListGatewayPublishStates(ctx context.Context) ([]gwmodel.GatewayPublishState, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT gateway_id, desired_version, applied_version, applied_digest, state, isolated_count, last_error, updated_at
		FROM gateway_publish_state
		ORDER BY CASE WHEN gateway_id = 'default' THEN 0 ELSE 1 END, gateway_id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]gwmodel.GatewayPublishState, 0)
	for rows.Next() {
		var st gwmodel.GatewayPublishState
		var updatedStr string
		if err := rows.Scan(&st.GatewayID, &st.DesiredVersion, &st.AppliedVersion, &st.AppliedDigest,
			&st.State, &st.IsolatedCount, &st.LastError, &updatedStr); err != nil {
			return nil, err
		}
		st.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
		out = append(out, st)
	}
	return out, rows.Err()
}

// UpsertGatewayPublishState persists the latest publish receipt for one gateway.
func (s *Store) UpsertGatewayPublishState(ctx context.Context, st gwmodel.GatewayPublishState) error {
	updatedStr := formatSessionTime(st.UpdatedAt.UTC())
	_, err := s.db.ExecContext(ctx, s.bind(`
		INSERT INTO gateway_publish_state (
			gateway_id, desired_version, applied_version, applied_digest, state, isolated_count, last_error, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(gateway_id) DO UPDATE SET
			desired_version = excluded.desired_version,
			applied_version = excluded.applied_version,
			applied_digest = excluded.applied_digest,
			state = excluded.state,
			isolated_count = excluded.isolated_count,
			last_error = excluded.last_error,
			updated_at = excluded.updated_at
	`), st.GatewayID, st.DesiredVersion, st.AppliedVersion, st.AppliedDigest, st.State, st.IsolatedCount, st.LastError, updatedStr)
	return err
}

type gwScanner interface {
	Scan(dest ...any) error
}

func scanGatewayRow(sc gwScanner) (gwmodel.GatewayNode, error) {
	var gw gwmodel.GatewayNode
	var enabled int
	var expStr, seenStr, createdStr, updatedStr string
	if err := sc.Scan(
		&gw.ID, &gw.GroupID, &gw.Name, &gw.Transport, &gw.Endpoint, &gw.PublicHost, &gw.Role, &gw.Priority, &enabled,
		&gw.CertFingerprint, &expStr, &gw.Status, &seenStr, &gw.LastError, &createdStr, &updatedStr,
	); err != nil {
		return gwmodel.GatewayNode{}, err
	}
	gw.Enabled = enabled != 0
	if expStr != "" {
		if t, err := time.Parse(time.RFC3339Nano, expStr); err == nil {
			u := t.UTC()
			gw.CertExpiresAt = &u
		}
	}
	if seenStr != "" {
		if t, err := time.Parse(time.RFC3339Nano, seenStr); err == nil {
			u := t.UTC()
			gw.LastSeenAt = &u
		}
	}
	gw.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	gw.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	return gw, nil
}
