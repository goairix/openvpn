// Package store implements the SQL management repository.
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

//go:embed migrations/001_initial.sql
var initialSchema string

//go:embed migrations/002_audit_and_mfa.sql
var auditAndMFASchema string

//go:embed migrations/003_session_history.sql
var sessionHistorySchema string

//go:embed migrations/004_zero_trust_governance.sql
var zeroTrustGovernanceSchema string

//go:embed migrations/005_flow_logs_and_anomalies.sql
var flowLogsAndAnomaliesSchema string

//go:embed migrations/006_multi_gateway_and_ha.sql
var multiGatewayAndHASchema string

//go:embed migrations/007_automation_and_syslog.sql
var automationAndSyslogSchema string

//go:embed migrations/008_webauthn_passkeys.sql
var webauthnPasskeysSchema string

//go:embed migrations/009_dns_proxy_and_network.sql
var dnsProxyAndNetworkSchema string

//go:embed migrations/011_edge_mux_tunnel_proxy.sql
var edgeMuxTunnelProxySchema string

//go:embed migrations/012_sdwan_backbone_and_pbr.sql
var sdwanBackboneAndPBRSchema string

var sqliteMigrations = []string{
	initialSchema,
	auditAndMFASchema,
	sessionHistorySchema,
	zeroTrustGovernanceSchema,
	flowLogsAndAnomaliesSchema,
	multiGatewayAndHASchema,
	automationAndSyslogSchema,
	webauthnPasskeysSchema,
	dnsProxyAndNetworkSchema,
	edgeMuxTunnelProxySchema,
	sdwanBackboneAndPBRSchema,
}

// AuditHook receives committed audit records for real-time downstream forwarding (e.g., Syslog).
type AuditHook func(at time.Time, actor, action string)

// Store owns the SQL connection pool and transaction dialect.
type Store struct {
	db        *sql.DB
	postgres  bool
	hookMu    sync.RWMutex
	auditHook AuditHook
}

// SetAuditHook registers an optional non-blocking callback invoked after each audit row commits.
func (s *Store) SetAuditHook(fn AuditHook) {
	s.hookMu.Lock()
	s.auditHook = fn
	s.hookMu.Unlock()
}

func (s *Store) emitAuditHook(at time.Time, actor, action string) {
	s.hookMu.RLock()
	fn := s.auditHook
	s.hookMu.RUnlock()
	if fn != nil && action != "" {
		fn(at, actor, action)
	}
}

var _ domain.Repository = (*Store)(nil)

// Open initializes the database and applies the initial schema.
func Open(ctx context.Context, path string) (*Store, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: absolute}
	dsn.RawQuery = "_pragma=busy_timeout%285000%29&_pragma=journal_mode%28WAL%29&_pragma=synchronous%28NORMAL%29&_txlock=immediate"
	db := sql.OpenDB(newSafeSQLiteConnector(dsn.String()))
	db.SetMaxOpenConns(1)
	db.SetConnMaxIdleTime(0)
	db.SetConnMaxLifetime(0)
	for _, migration := range sqliteMigrations {
		if _, err := db.ExecContext(ctx, migration); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("initialize database: %w", err)
		}
	}
	if err := ensureSQLiteColumn(ctx, db, "api_tokens", "read_only", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate api_tokens.read_only: %w", err)
	}
	s := &Store{db: db}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("begin timestamp normalization: %w", err)
	}
	if err := s.normalizeAuditTimestamps(ctx, tx); err != nil {
		_ = tx.Rollback()
		_ = db.Close()
		return nil, fmt.Errorf("normalize audit timestamps: %w", err)
	}
	if err := tx.Commit(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("commit timestamp normalization: %w", err)
	}
	return s, nil
}

// DesiredPolicyVersion reads the latest desired policy version from a SQLite
// database in read-only mode without creating files or running migrations.
func DesiredPolicyVersion(ctx context.Context, path string) (uint64, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return 0, err
	}
	dsn := url.URL{Scheme: "file", Path: absolute}
	dsn.RawQuery = "mode=ro&_pragma=busy_timeout%282000%29"
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return 0, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var version uint64
	if err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM desired_policies").Scan(&version); err != nil {
		return 0, err
	}
	return version, nil
}

// Close closes the SQLite database.
func (s *Store) Close() error {
	return s.db.Close()
}

// State reads the current business state.
func (s *Store) State(ctx context.Context) (domain.State, error) {
	return readState(s.db.QueryRowContext(ctx, "SELECT body FROM state WHERE id = 1"))
}

func readState(row *sql.Row) (domain.State, error) {
	var state domain.State
	var body []byte
	err := row.Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	return state, json.Unmarshal(body, &state)
}

// Latest returns the newest desired policy or the empty bootstrap version.
func (s *Store) Latest(ctx context.Context) (domain.Snapshot, error) {
	var snapshot domain.Snapshot
	var body []byte
	err := s.db.QueryRowContext(ctx, "SELECT body FROM desired_policies ORDER BY version DESC LIMIT 1").Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return snapshot, nil
	}
	if err != nil {
		return snapshot, err
	}
	return snapshot, json.Unmarshal(body, &snapshot)
}

// Audit returns events in commit order.
func (s *Store) Audit(ctx context.Context) ([]domain.Event, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT created_at, actor, action FROM audit ORDER BY id")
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
	return events, rows.Err()
}

// Commit persists business state, the new desired policy and its audit event together.
func (s *Store) Commit(ctx context.Context, actor, action string, change func(*domain.State, uint64) (domain.Snapshot, error)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	query := "SELECT body FROM state WHERE id = 1"
	if s.postgres {
		// Lock the singleton before reading the state or assigning a policy version.
		query += " FOR UPDATE"
	}
	state, err := readState(tx.QueryRowContext(ctx, query))
	if err != nil {
		return err
	}
	var version uint64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) + 1 FROM desired_policies").Scan(&version); err != nil {
		return err
	}
	snapshot, err := change(&state, version)
	if err != nil {
		return err
	}
	body, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.bind("INSERT INTO state VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET body = excluded.body"), body); err != nil {
		return err
	}
	body, err = json.Marshal(snapshot)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.bind("INSERT INTO desired_policies VALUES (?, ?)"), version, body); err != nil {
		return err
	}
	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, s.bind("INSERT INTO audit (created_at, actor, action) VALUES (?, ?, ?)"), formatSessionTime(now), actor, action); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.emitAuditHook(now, actor, action)
	return nil
}

// AppendDynamicSnapshot evaluates build under a serialized state lock and inserts a new desired policy version
// ONLY when build returns changed=true, without mutating the persistent business state JSON.
func (s *Store) AppendDynamicSnapshot(
	ctx context.Context,
	actor, action string,
	build func(state domain.State, latest domain.Snapshot, nextVersion uint64) (domain.Snapshot, bool, error),
) (bool, uint64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, 0, err
	}
	defer tx.Rollback()

	query := "SELECT body FROM state WHERE id = 1"
	if s.postgres {
		query += " FOR UPDATE"
	}
	state, err := readState(tx.QueryRowContext(ctx, query))
	if err != nil {
		return false, 0, err
	}

	var latest domain.Snapshot
	var latestBody []byte
	err = tx.QueryRowContext(ctx, "SELECT body FROM desired_policies ORDER BY version DESC LIMIT 1").Scan(&latestBody)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, 0, err
	}
	if len(latestBody) > 0 {
		if err := json.Unmarshal(latestBody, &latest); err != nil {
			return false, 0, err
		}
	}

	var nextVersion uint64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) + 1 FROM desired_policies").Scan(&nextVersion); err != nil {
		return false, 0, err
	}

	snapshot, changed, err := build(state, latest, nextVersion)
	if err != nil {
		return false, 0, err
	}
	if !changed {
		return false, latest.Version, nil
	}

	body, err := json.Marshal(snapshot)
	if err != nil {
		return false, 0, err
	}
	if _, err := tx.ExecContext(ctx, s.bind("INSERT INTO desired_policies VALUES (?, ?)"), nextVersion, body); err != nil {
		return false, 0, err
	}
	now := time.Now().UTC()
	if action != "" {
		if _, err := tx.ExecContext(ctx, s.bind("INSERT INTO audit (created_at, actor, action) VALUES (?, ?, ?)"), formatSessionTime(now), actor, action); err != nil {
			return false, 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, 0, err
	}
	s.emitAuditHook(now, actor, action)
	return true, nextVersion, nil
}

// Policy reads a previously generated snapshot for recovery and revocation comparisons.
func (s *Store) Policy(ctx context.Context, version uint64) (domain.Snapshot, error) {
	var snapshot domain.Snapshot
	if version == 0 {
		return snapshot, nil
	}
	var body []byte
	if err := s.db.QueryRowContext(ctx, s.bind("SELECT body FROM desired_policies WHERE version = ?"), version).Scan(&body); err != nil {
		return snapshot, err
	}
	return snapshot, json.Unmarshal(body, &snapshot)
}

// Record appends an audit event for a read-side operation such as profile delivery.
func (s *Store) Record(ctx context.Context, actor, action string) error {
	now := time.Now().UTC()
	if _, err := s.db.ExecContext(ctx, s.bind("INSERT INTO audit (created_at, actor, action) VALUES (?, ?, ?)"), formatSessionTime(now), actor, action); err != nil {
		return err
	}
	s.emitAuditHook(now, actor, action)
	return nil
}

type sqlExecQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// normalizeAuditTimestamps upgrades legacy variable-width RFC3339Nano timestamps to fixed-width UTC
// so lexicographical SQL range queries never misorder exact-second rows ('Z' > '.').
func (s *Store) normalizeAuditTimestamps(ctx context.Context, exec sqlExecQuerier) error {
	rows, err := exec.QueryContext(ctx, s.bind("SELECT id, created_at FROM audit WHERE LENGTH(created_at) != ? OR created_at NOT LIKE '%Z'"), len(sessionTimeLayout))
	if err != nil {
		return err
	}
	type fix struct {
		id  int64
		raw string
	}
	var pending []fix
	for rows.Next() {
		var item fix
		if err := rows.Scan(&item.id, &item.raw); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, item := range pending {
		parsed, err := parseSessionTime(item.raw)
		if err != nil {
			continue
		}
		if _, err := exec.ExecContext(ctx, s.bind("UPDATE audit SET created_at = ? WHERE id = ?"), formatSessionTime(parsed), item.id); err != nil {
			return err
		}
	}
	return nil
}

// IsPostgres reports whether this store is backed by PostgreSQL rather than SQLite.
func (s *Store) IsPostgres() bool {
	return s != nil && s.postgres
}

// SQLiteVacuumInto writes a consistent online SQLite snapshot to destPath without blocking active readers.
func (s *Store) SQLiteVacuumInto(ctx context.Context, destPath string) error {
	if s.postgres {
		return errors.New("SQLiteVacuumInto is only supported for SQLite stores")
	}
	_, err := s.db.ExecContext(ctx, "VACUUM INTO ?", destPath)
	return err
}
