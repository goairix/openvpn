package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

func (s *Store) boolVal(v bool) any {
	if s.postgres {
		return v
	}
	if v {
		return 1
	}
	return 0
}

func formatOptionalTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return formatSessionTime(*t)
}

func escapeLikePattern(raw string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(strings.ToLower(strings.TrimSpace(raw)))
}

func parseOptionalTime(raw string) *time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if ts, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		u := ts.UTC()
		return &u
	}
	if ts, err := time.Parse(time.RFC3339, raw); err == nil {
		u := ts.UTC()
		return &u
	}
	return nil
}

func parseReqTime(raw string) time.Time {
	if t := parseOptionalTime(raw); t != nil {
		return *t
	}
	return time.Time{}
}

// ListConnectors lists all registered outbound edge connectors.
func (s *Store) ListConnectors(ctx context.Context) ([]netmodel.EdgeConnector, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, gateway_id, token_prefix, token_hash, enabled, description,
		       last_remote_ip, last_version, last_seen_at, created_at, updated_at
		FROM edge_connectors
		ORDER BY created_at DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []netmodel.EdgeConnector
	for rows.Next() {
		rec, err := scanConnector(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetConnector fetches one edge connector by ID.
func (s *Store) GetConnector(ctx context.Context, id string) (netmodel.EdgeConnector, bool, error) {
	row := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, name, gateway_id, token_prefix, token_hash, enabled, description,
		       last_remote_ip, last_version, last_seen_at, created_at, updated_at
		FROM edge_connectors WHERE id = ?`), id)
	rec, err := scanConnector(row)
	if errors.Is(err, sql.ErrNoRows) {
		return netmodel.EdgeConnector{}, false, nil
	}
	if err != nil {
		return netmodel.EdgeConnector{}, false, err
	}
	return rec, true, nil
}

// LookupConnectorByTokenHash authenticates a connector by its SHA-256 token hash.
func (s *Store) LookupConnectorByTokenHash(ctx context.Context, tokenHash string) (netmodel.EdgeConnector, bool, error) {
	row := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, name, gateway_id, token_prefix, token_hash, enabled, description,
		       last_remote_ip, last_version, last_seen_at, created_at, updated_at
		FROM edge_connectors WHERE token_hash = ?`), tokenHash)
	rec, err := scanConnector(row)
	if errors.Is(err, sql.ErrNoRows) {
		return netmodel.EdgeConnector{}, false, nil
	}
	if err != nil {
		return netmodel.EdgeConnector{}, false, err
	}
	return rec, true, nil
}

// SaveConnector inserts or updates an edge connector record.
func (s *Store) SaveConnector(ctx context.Context, conn netmodel.EdgeConnector) error {
	now := time.Now().UTC()
	if conn.CreatedAt.IsZero() {
		conn.CreatedAt = now
	}
	if conn.UpdatedAt.IsZero() {
		conn.UpdatedAt = now
	}
	_, err := s.db.ExecContext(ctx, s.bind(`
		INSERT INTO edge_connectors (
			id, name, gateway_id, token_prefix, token_hash, enabled, description,
			last_remote_ip, last_version, last_seen_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			gateway_id = excluded.gateway_id,
			enabled = excluded.enabled,
			description = excluded.description,
			updated_at = excluded.updated_at`),
		conn.ID, conn.Name, conn.GatewayID, conn.TokenPrefix, conn.TokenHash,
		s.boolVal(conn.Enabled), conn.Description,
		conn.LastRemoteIP, conn.LastVersion, formatOptionalTime(conn.LastSeenAt),
		formatSessionTime(conn.CreatedAt),
		formatSessionTime(conn.UpdatedAt),
	)
	return err
}

// RotateConnectorToken replaces the stored token prefix and hash for an existing connector.
func (s *Store) RotateConnectorToken(ctx context.Context, id, tokenPrefix, tokenHash string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE edge_connectors SET token_prefix = ?, token_hash = ?, updated_at = ? WHERE id = ?`),
		tokenPrefix, tokenHash, formatSessionTime(now), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// TouchConnectorTelemetry records the latest remote IP, CLI version, and heartbeat timestamp.
func (s *Store) TouchConnectorTelemetry(ctx context.Context, id, remoteIP, version string, seenAt time.Time) error {
	_, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE edge_connectors SET last_remote_ip = ?, last_version = ?, last_seen_at = ? WHERE id = ?`),
		remoteIP, version, formatSessionTime(seenAt), id)
	return err
}

// DeleteConnector deletes an edge connector by ID.
func (s *Store) DeleteConnector(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, s.bind(`DELETE FROM edge_connectors WHERE id = ?`), id)
	return err
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanConnector(r rowScanner) (netmodel.EdgeConnector, error) {
	var rec netmodel.EdgeConnector
	var enabledRaw any
	var lastSeenRaw, createdRaw, updatedRaw string
	err := r.Scan(
		&rec.ID, &rec.Name, &rec.GatewayID, &rec.TokenPrefix, &rec.TokenHash,
		&enabledRaw, &rec.Description, &rec.LastRemoteIP, &rec.LastVersion,
		&lastSeenRaw, &createdRaw, &updatedRaw,
	)
	if err != nil {
		return netmodel.EdgeConnector{}, err
	}
	rec.Enabled = scanBoolAny(enabledRaw)
	rec.LastSeenAt = parseOptionalTime(lastSeenRaw)
	rec.CreatedAt = parseReqTime(createdRaw)
	rec.UpdatedAt = parseReqTime(updatedRaw)
	return rec, nil
}

func scanBoolAny(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case int64:
		return x != 0
	case int:
		return x != 0
	case []byte:
		return string(x) == "1" || strings.EqualFold(string(x), "true")
	case string:
		return x == "1" || strings.EqualFold(x, "true")
	default:
		return false
	}
}

// ListTunnelServices lists all published reverse tunnel services.
func (s *Store) ListTunnelServices(ctx context.Context) ([]netmodel.TunnelService, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, connector_id, protocol, local_target, access_mode, resource_id,
		       public_host, listen_port, allowed_source_cidrs_json, rate_limit_rps,
		       rate_limit_burst, max_connections, expires_at, exit_profile_id,
		       enabled, description, created_at, updated_at
		FROM tunnel_services
		ORDER BY created_at DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []netmodel.TunnelService
	for rows.Next() {
		rec, err := scanTunnelService(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetTunnelService fetches one tunnel service by ID.
func (s *Store) GetTunnelService(ctx context.Context, id string) (netmodel.TunnelService, bool, error) {
	row := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, name, connector_id, protocol, local_target, access_mode, resource_id,
		       public_host, listen_port, allowed_source_cidrs_json, rate_limit_rps,
		       rate_limit_burst, max_connections, expires_at, exit_profile_id,
		       enabled, description, created_at, updated_at
		FROM tunnel_services WHERE id = ?`), id)
	rec, err := scanTunnelService(row)
	if errors.Is(err, sql.ErrNoRows) {
		return netmodel.TunnelService{}, false, nil
	}
	if err != nil {
		return netmodel.TunnelService{}, false, err
	}
	return rec, true, nil
}

// FindTunnelServiceByPublicHost finds an enabled L7 tunnel service bound to publicHost.
func (s *Store) FindTunnelServiceByPublicHost(ctx context.Context, publicHost string) (netmodel.TunnelService, bool, error) {
	host := netmodel.NormalizeSNIHost(publicHost)
	if host == "" {
		return netmodel.TunnelService{}, false, nil
	}
	row := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, name, connector_id, protocol, local_target, access_mode, resource_id,
		       public_host, listen_port, allowed_source_cidrs_json, rate_limit_rps,
		       rate_limit_burst, max_connections, expires_at, exit_profile_id,
		       enabled, description, created_at, updated_at
		FROM tunnel_services WHERE public_host = ?`), host)
	rec, err := scanTunnelService(row)
	if errors.Is(err, sql.ErrNoRows) {
		return netmodel.TunnelService{}, false, nil
	}
	if err != nil {
		return netmodel.TunnelService{}, false, err
	}
	return rec, true, nil
}

// SaveTunnelService inserts or updates a reverse tunnel service.
func (s *Store) SaveTunnelService(ctx context.Context, svc netmodel.TunnelService) error {
	now := time.Now().UTC()
	if svc.CreatedAt.IsZero() {
		svc.CreatedAt = now
	}
	svc.UpdatedAt = now
	cidrsJSON, err := json.Marshal(svc.AllowedSourceCIDRs)
	if err != nil {
		return err
	}
	if string(cidrsJSON) == "null" {
		cidrsJSON = []byte("[]")
	}
	_, err = s.db.ExecContext(ctx, s.bind(`
		INSERT INTO tunnel_services (
			id, name, connector_id, protocol, local_target, access_mode, resource_id,
			public_host, listen_port, allowed_source_cidrs_json, rate_limit_rps,
			rate_limit_burst, max_connections, expires_at, exit_profile_id,
			enabled, description, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			connector_id = excluded.connector_id,
			protocol = excluded.protocol,
			local_target = excluded.local_target,
			access_mode = excluded.access_mode,
			resource_id = excluded.resource_id,
			public_host = excluded.public_host,
			listen_port = excluded.listen_port,
			allowed_source_cidrs_json = excluded.allowed_source_cidrs_json,
			rate_limit_rps = excluded.rate_limit_rps,
			rate_limit_burst = excluded.rate_limit_burst,
			max_connections = excluded.max_connections,
			expires_at = excluded.expires_at,
			exit_profile_id = excluded.exit_profile_id,
			enabled = excluded.enabled,
			description = excluded.description,
			updated_at = excluded.updated_at`),
		svc.ID, svc.Name, svc.ConnectorID, svc.Protocol, svc.LocalTarget, svc.AccessMode,
		svc.ResourceID, svc.PublicHost, int(svc.ListenPort), string(cidrsJSON),
		svc.RateLimitRPS, svc.RateLimitBurst, svc.MaxConnections,
		formatOptionalTime(svc.ExpiresAt), svc.ExitProfileID,
		s.boolVal(svc.Enabled), svc.Description,
		formatSessionTime(svc.CreatedAt),
		formatSessionTime(svc.UpdatedAt),
	)
	return err
}

// DeleteTunnelService removes one tunnel service by ID.
func (s *Store) DeleteTunnelService(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, s.bind(`DELETE FROM tunnel_services WHERE id = ?`), id)
	return err
}

func scanTunnelService(r rowScanner) (netmodel.TunnelService, error) {
	var svc netmodel.TunnelService
	var listenPort int
	var cidrsRaw, expiresRaw, createdRaw, updatedRaw string
	var enabledRaw any
	err := r.Scan(
		&svc.ID, &svc.Name, &svc.ConnectorID, &svc.Protocol, &svc.LocalTarget,
		&svc.AccessMode, &svc.ResourceID, &svc.PublicHost, &listenPort,
		&cidrsRaw, &svc.RateLimitRPS, &svc.RateLimitBurst, &svc.MaxConnections,
		&expiresRaw, &svc.ExitProfileID, &enabledRaw, &svc.Description,
		&createdRaw, &updatedRaw,
	)
	if err != nil {
		return netmodel.TunnelService{}, err
	}
	svc.ListenPort = uint16(listenPort)
	svc.Enabled = scanBoolAny(enabledRaw)
	svc.ExpiresAt = parseOptionalTime(expiresRaw)
	svc.CreatedAt = parseReqTime(createdRaw)
	svc.UpdatedAt = parseReqTime(updatedRaw)
	if strings.TrimSpace(cidrsRaw) != "" {
		_ = json.Unmarshal([]byte(cidrsRaw), &svc.AllowedSourceCIDRs)
	}
	return svc, nil
}

// InsertEdgeAccessLog records one edge tunnel or managed proxy access event.
func (s *Store) InsertEdgeAccessLog(ctx context.Context, rec netmodel.EdgeAccessLog) error {
	if rec.GatewayID == "" {
		rec.GatewayID = "default"
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, s.bind(`
		INSERT INTO edge_access_logs (
			gateway_id, created_at, kind, actor, source_ip, protocol, target, action, reason, bytes_in, bytes_out
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		rec.GatewayID, formatSessionTime(rec.CreatedAt),
		rec.Kind, rec.Actor, rec.SourceIP, rec.Protocol, rec.Target,
		rec.Action, rec.Reason, rec.BytesIn, rec.BytesOut,
	)
	return err
}

// ListEdgeAccessLogs queries recent edge access logs with optional filters.
func (s *Store) ListEdgeAccessLogs(ctx context.Context, filter netmodel.EdgeAccessLogFilter) ([]netmodel.EdgeAccessLog, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var where []string
	var args []any
	if k := strings.TrimSpace(filter.Kind); k != "" {
		where = append(where, "kind = ?")
		args = append(args, k)
	}
	if a := strings.TrimSpace(filter.Action); a != "" {
		where = append(where, "action = ?")
		args = append(args, a)
	}
	if actor := strings.TrimSpace(filter.Actor); actor != "" {
		where = append(where, `LOWER(actor) LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLikePattern(actor)+"%")
	}
	q := `SELECT id, gateway_id, created_at, kind, actor, source_ip, protocol, target, action, reason, bytes_in, bytes_out FROM edge_access_logs`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY created_at DESC, id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, s.bind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []netmodel.EdgeAccessLog
	for rows.Next() {
		var rec netmodel.EdgeAccessLog
		var createdRaw string
		if err := rows.Scan(
			&rec.ID, &rec.GatewayID, &createdRaw, &rec.Kind, &rec.Actor,
			&rec.SourceIP, &rec.Protocol, &rec.Target, &rec.Action, &rec.Reason,
			&rec.BytesIn, &rec.BytesOut,
		); err != nil {
			return nil, err
		}
		rec.CreatedAt = parseReqTime(createdRaw)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// PurgeEdgeAccessLogs deletes edge access logs older than before.
func (s *Store) PurgeEdgeAccessLogs(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, s.bind(`DELETE FROM edge_access_logs WHERE created_at < ?`),
		formatSessionTime(before))
	return err
}
